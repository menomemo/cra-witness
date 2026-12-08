"""Attestation generator for embedded ELF and Mach-O firmware builds with zero host-path leakage."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from ._version import __version__
from .binary_inspect import inspect_binary_executable_bytes, sha256_file
from .crypto_dsse import public_key_fingerprint, sign_dsse
from .map_parsers import extract_archive_and_member, is_lto_opaque_object, parse_linker_map
from .merkle import build_proprietary_commitments

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE_WITNESS = "https://cra-witness.dev/attestation/slsa-cdxa/v2"
SLSA_BUILD_TYPE = "https://slsa.dev/provenance/v1"

SDK_RUNTIME_ARCHIVES = {
    "libgcc.a",
    "libc.a",
    "libc_nano.a",
    "libm.a",
    "libnosys.a",
    "libg.a",
    "libg_nano.a",
    "libstdc++.a",
    "libstdc++_nano.a",
    "libsupc++.a",
    "libcompiler_rt.a",
    "libclang_rt.builtins.a",
}

SDK_RUNTIME_OBJECTS = {
    "crt0.o",
    "crt1.o",
    "crti.o",
    "crtn.o",
    "crtbegin.o",
    "crtend.o",
    "crtbeginS.o",
    "crtendS.o",
    "Scrt1.o",
    "rcrt1.o",
}


def sanitize_unit_label(raw_obj_path: str) -> str:
    """
    Normalizes an internal `.o` path to a clean relative label without leaking local usernames,
    `/Users/...`, `/home/...`, `/var/folders/...`, or `/tmp/...` host directories.
    """
    s = raw_obj_path.strip().replace("\\", "/")
    p = Path(s)
    name = p.name or "unit.o"
    # Keep up to the immediate parent dir only if it is a safe relative workspace folder (not system/tmp)
    parent = p.parent.name if p.parent and p.parent.name not in ("", "/", ".", "tmp", "T") else ""
    if parent and not parent.startswith("tmp") and not any(
        seg in s for seg in ("/Users/", "/home/", "/var/folders/", "/private/var/")
    ):
        return f"{parent}/{name}"
    return name


def archive_member_list(archive_path: Path, ar_bin: str | None = None) -> list[str]:
    """Lists `.o` object members inside a static `.a` archive via `ar -t`."""
    if not archive_path.exists():
        return []
    ar = ar_bin or ("/usr/bin/ar" if Path("/usr/bin/ar").exists() else "ar")
    res = subprocess.run([ar, "-t", str(archive_path)], capture_output=True, text=True)
    if res.returncode != 0:
        return []
    members: list[str] = []
    for raw in res.stdout.splitlines():
        name = raw.strip().rstrip("/")
        if not name or name.startswith("__.SYMDEF"):
            continue
        members.append(name)
    return members


def _resolve_archive_path(raw_arch: str, search_dirs: list[Path] | None = None) -> Path | None:
    p = Path(raw_arch)
    if p.exists():
        return p
    if search_dirs:
        for d in search_dirs:
            cand = d / p.name
            if cand.exists():
                return cand
    return None


def _is_sdk_runtime_archive(arch_raw: str, overrides: dict[str, dict[str, str]] | None) -> bool:
    name = Path(arch_raw).name
    if overrides and (arch_raw in overrides or name in overrides):
        return False
    return name in SDK_RUNTIME_ARCHIVES


def _is_sdk_runtime_object(obj_desc: str) -> bool:
    s = obj_desc.strip()
    name = Path(s).name
    return (
        s.endswith(".tbd")
        or ".sdk/" in s
        or s.startswith("/usr/lib/")
        or s.startswith("/Library/")
        or name in SDK_RUNTIME_OBJECTS
    )


def _guess_component_meta(archive_path_str: str) -> dict[str, str]:
    p = Path(archive_path_str)
    parts = p.parts
    if "Cellar" in parts:
        c_idx = parts.index("Cellar")
        if c_idx + 2 < len(parts):
            pkg = parts[c_idx + 1]
            ver = parts[c_idx + 2].split("_")[0]
            return {"name": pkg, "version": ver, "purl": f"pkg:generic/{pkg}@{ver}", "archive_name": p.name}
    stem = p.stem.removeprefix("lib")
    m_ver = re.match(r"^([A-Za-z0-9_+-]+)-(\d+\.\d+(?:\.\d+)?)$", stem)
    if m_ver:
        pkg, ver = m_ver.groups()
        return {"name": pkg, "version": ver, "purl": f"pkg:generic/{pkg}@{ver}", "archive_name": p.name}
    return {"name": stem, "version": "unknown", "purl": f"pkg:generic/{stem}@unknown", "archive_name": p.name}


def _collect_builder_provenance(ci_env: dict[str, str] | None = None) -> dict[str, Any]:
    """
    Records builder identity honestly.
    CRITICAL SECURITY INVARIANT (TA-06): Environment variables (`GITHUB_ACTIONS=true`, `GITLAB_CI=true`, etc.)
    alone NEVER justify `TIER_2` or `TIER_3`. An attestor without an externally verified Sigstore bundle
    remains `TIER_1_SELF_ASSERTED_KEY`, and any env-claimed CI platform is tagged `unverified_ci_env_claim`.
    """
    env = dict(os.environ)
    if ci_env is not None:
        # When explicit ci_env dict is injected (e.g. unit tests or isolated runners), overlay onto clean defaults
        merged = {
            k: v
            for k, v in env.items()
            if k not in ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_WORKFLOW_REF", "GITHUB_WORKFLOW", "GITLAB_CI")
        }
        merged.update(ci_env)
        env = merged

    builder_id = f"urn:cra-witness:builder:local-cli:v{__version__}"
    ci_claim: dict[str, Any] | None = None

    if env.get("GITHUB_ACTIONS") == "true":
        repo = env.get("GITHUB_REPOSITORY")
        ci_claim = {
            "claimedPlatform": "github-actions",
            "claimedRepository": repo,
            "claimedWorkflowRef": env.get("GITHUB_WORKFLOW_REF") or env.get("GITHUB_WORKFLOW"),
            "claimedCommitSha": env.get("GITHUB_SHA"),
            "cryptographicallyVerified": False,
            "status": "unverified_ci_env_claim",
        }
        builder_id = f"https://github.com/{repo}" if repo else "https://github.com/actions"
    elif env.get("GITLAB_CI") == "true":
        ci_claim = {
            "claimedPlatform": "gitlab-ci",
            "claimedRepository": env.get("CI_PROJECT_PATH"),
            "claimedWorkflowRef": env.get("CI_JOB_NAME"),
            "claimedCommitSha": env.get("CI_COMMIT_SHA"),
            "cryptographicallyVerified": False,
            "status": "unverified_ci_env_claim",
        }
        builder_id = env.get("CI_PROJECT_URL") or "https://gitlab.com/ci"

    return {
        "builderTrustTier": "TIER_1_SELF_ASSERTED_KEY",
        "builder": {"id": builder_id},
        "oidcIssuer": None,
        "transparencyLogUri": None,
        "ciEnvClaim": ci_claim,
    }


def _collect_compile_commands_metadata(cc_path: Path | None) -> dict[str, Any]:
    if not cc_path or not cc_path.exists():
        return {"present": False, "translation_unit_count": 0}
    try:
        entries = json.loads(cc_path.read_text(encoding="utf-8"))
        flags_summary: set[str] = set()
        for item in entries:
            cmd_str = item.get("command") or " ".join(item.get("arguments", []))
            for flag in ("-ffunction-sections", "-fdata-sections", "-Os", "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-flto"):
                if flag in cmd_str:
                    flags_summary.add(flag)
        return {
            "present": True,
            "translation_unit_count": len(entries),
            "hardening_flags_observed": sorted(flags_summary),
        }
    except Exception:
        return {"present": True, "parse_error": True}


def attest_artifacts(
    binary_path: Path,
    map_path: Path,
    priv_pem: Path,
    pub_pem: Path | None,
    key_id: str,
    redact_secret: bytes,
    out_bundle_path: Path | None = None,
    out_openings_path: Path | None = None,
    component_overrides: dict[str, dict[str, str]] | None = None,
    archive_search_dirs: list[Path] | None = None,
    compile_commands_path: Path | None = None,
    ci_env: dict[str, str] | None = None,
    build_ms: float | None = None,
    ar_bin: str | None = None,
) -> dict[str, Any]:
    """
    Produces a zero-source deterministic DSSE-signed v2 attestation from an ELF/Mach-O firmware binary
    and its GNU ld / LLVM lld / Apple ld64 linker map, plus a private selective-disclosure vault.
    """
    t0 = time.perf_counter()
    bin_info = inspect_binary_executable_bytes(binary_path)
    parsed = parse_linker_map(map_path)
    cc_meta = _collect_compile_commands_metadata(compile_commands_path)
    prov = _collect_builder_provenance(ci_env)
    signer_fp = public_key_fingerprint(pub_pem) if (pub_pem and pub_pem.exists()) else None

    obj_bytes = parsed["object_exec_bytes"]
    all_referenced = set(parsed["referenced_objects"]) | set(obj_bytes.keys())

    archive_buckets: dict[str, dict[str, Any]] = {}
    raw_proprietary_units: list[dict[str, Any]] = []
    sdk_runtime_bytes = 0
    lto_opaque_bytes = 0
    linker_synth_bytes = int(parsed.get("linker_synthesized_bytes", 0))
    alignment_fill_bytes = int(parsed.get("alignment_fill_bytes", 0))

    for obj_desc in sorted(all_referenced):
        sz = int(obj_bytes.get(obj_desc, 0))
        arch_str, member = extract_archive_and_member(obj_desc)
        if is_lto_opaque_object(obj_desc):
            lto_opaque_bytes += sz
        elif arch_str:
            if _is_sdk_runtime_archive(arch_str, component_overrides):
                sdk_runtime_bytes += sz
            else:
                bucket = archive_buckets.setdefault(
                    arch_str,
                    {
                        "archive_raw": arch_str,
                        "live_members": set(),
                        "dead_stripped_members": set(),
                        "live_exec_bytes": 0,
                    },
                )
                if sz > 0:
                    if member:
                        bucket["live_members"].add(member)
                    bucket["live_exec_bytes"] += sz
                elif member:
                    bucket["dead_stripped_members"].add(member)
        elif _is_sdk_runtime_object(obj_desc):
            sdk_runtime_bytes += sz
        elif sz > 0:
            obj_p = Path(obj_desc)
            obj_sha = sha256_file(obj_p) if obj_p.exists() and obj_p.is_file() else "postlink_redacted"
            raw_proprietary_units.append(
                {
                    "unit_label": sanitize_unit_label(obj_desc),
                    "live_exec_bytes": sz,
                    "object_sha256": obj_sha,
                }
            )

    components: list[dict[str, Any]] = []
    slsa_deps: list[dict[str, Any]] = []
    third_party_live_bytes = 0

    for arch_raw, st in sorted(archive_buckets.items()):
        resolved_arch = _resolve_archive_path(arch_raw, archive_search_dirs)
        arch_sha = sha256_file(resolved_arch) if resolved_arch else "archive_unavailable_on_disk"
        total_members = archive_member_list(resolved_arch, ar_bin=ar_bin) if resolved_arch else []

        live_members = sorted(st["live_members"])
        dead_stripped = sorted(st["dead_stripped_members"] - st["live_members"])
        if total_members:
            unreferenced = sorted(set(total_members) - st["live_members"] - st["dead_stripped_members"])
            total_cnt = len(total_members)
        else:
            unreferenced = []
            total_cnt = max(1, len(live_members) + len(dead_stripped))

        reduction_pct = round((1.0 - (len(live_members) / max(1, total_cnt))) * 100.0, 1)
        meta = _guess_component_meta(arch_raw)
        if component_overrides:
            override = component_overrides.get(arch_raw) or component_overrides.get(Path(arch_raw).name)
            if override:
                meta.update(override)

        live_bytes = int(st["live_exec_bytes"])
        third_party_live_bytes += live_bytes

        components.append(
            {
                "type": "library",
                "bom-ref": meta["purl"],
                "name": meta["name"],
                "version": meta["version"],
                "purl": meta["purl"],
                "hashes": [{"alg": "SHA-256", "content": arch_sha}],
                "properties": [
                    {"name": "cra-witness:archive_file", "value": meta["archive_name"]},
                    {"name": "cra-witness:archive_total_objects", "value": str(total_cnt)},
                    {"name": "cra-witness:live_linked_objects_count", "value": str(len(live_members))},
                    {"name": "cra-witness:dead_stripped_objects_count", "value": str(len(dead_stripped))},
                    {"name": "cra-witness:unreferenced_objects_count", "value": str(len(unreferenced))},
                    {"name": "cra-witness:dead_strip_reduction_pct", "value": str(reduction_pct)},
                    {"name": "cra-witness:linked_exec_bytes", "value": str(live_bytes)},
                    {"name": "cra-witness:live_linked_members", "value": json.dumps(live_members)},
                    {"name": "cra-witness:dead_stripped_members", "value": json.dumps(dead_stripped)},
                    {"name": "cra-witness:unreferenced_members", "value": json.dumps(unreferenced)},
                ],
            }
        )
        slsa_deps.append(
            {
                "uri": f"{meta['purl']}#{meta['archive_name']}",
                "digest": {"sha256": arch_sha},
            }
        )

    merkle_data = build_proprietary_commitments(raw_proprietary_units, redact_secret)
    prop_live_bytes = sum(u["live_exec_bytes"] for u in raw_proprietary_units)
    total_exec_disk = int(bin_info["exec_bytes"])
    linker_and_fill = linker_synth_bytes + alignment_fill_bytes
    accounted_bytes = (
        third_party_live_bytes
        + prop_live_bytes
        + sdk_runtime_bytes
        + lto_opaque_bytes
        + linker_and_fill
    )
    coverage_pct = round((accounted_bytes / max(1, total_exec_disk)) * 100.0, 2)

    bundle_path = out_bundle_path or binary_path.with_suffix(".cra-witness.dsse.json")
    openings_path = out_openings_path or binary_path.with_suffix(".cra-witness.private-openings.json")

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{"name": binary_path.name, "digest": {"sha256": bin_info["sha256"]}}],
        "predicateType": PREDICATE_TYPE_WITNESS,
        "predicate": {
            "toolVersion": __version__,
            "binaryInspection": {
                "format": bin_info["format"],
                "arch": bin_info["arch"],
                "measurementSource": bin_info["measurement_source"],
                "fileSizeBytes": bin_info["file_size_bytes"],
                "execBytes": total_exec_disk,
            },
            "slsaProvenance": {
                "buildType": SLSA_BUILD_TYPE,
                "builder": prov["builder"],
                "builderTrustTier": prov["builderTrustTier"],
                "ciEnvClaim": prov["ciEnvClaim"],
                "signerSpkiFingerprint": signer_fp,
                "buildConfig": {
                    "linker_format": parsed["linker_format"],
                    "compile_commands": cc_meta,
                    "source_bytes_exported": 0,
                },
                "resolvedDependencies": slsa_deps,
            },
            "cyclonedx": {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {
                    "component": {
                        "type": "firmware",
                        "name": binary_path.name,
                        "hashes": [{"alg": "SHA-256", "content": bin_info["sha256"]}],
                        "properties": [
                            {"name": "binary_size_bytes", "value": str(bin_info["file_size_bytes"])},
                            {"name": "binary_exec_bytes", "value": str(total_exec_disk)},
                        ],
                    }
                },
                "components": components,
                "declarations": {
                    "attestations": [
                        {
                            "summary": "Zero-Source Linker-Map Reachability, Dead-Strip Filtering, and Salted Merkle Commitments",
                            "assessor": {"thirdParty": False, "organization": {"name": prov["builder"]["id"]}},
                            "claims": [
                                {
                                    "target": binary_path.name,
                                    "predicate": "EXEC_SECTION_ACCOUNTABILITY",
                                    "measured_binary_exec_bytes": total_exec_disk,
                                    "map_exec_bytes": int(parsed["map_total_exec_bytes"]),
                                    "accounted_exec_bytes": accounted_bytes,
                                    "third_party_archive_bytes": third_party_live_bytes,
                                    "proprietary_redacted_bytes": prop_live_bytes,
                                    "sdk_runtime_bytes": sdk_runtime_bytes,
                                    "lto_opaque_bytes": lto_opaque_bytes,
                                    "linker_synthesized_bytes": linker_synth_bytes,
                                    "alignment_fill_bytes": alignment_fill_bytes,
                                    "exec_coverage_pct": coverage_pct,
                                },
                                {
                                    "target": binary_path.name,
                                    "predicate": "SOURCE_CONFIDENTIALITY_MERKLE",
                                    "proprietary_merkle_root": merkle_data["merkle_root"],
                                    "proprietary_unit_count": merkle_data["leaf_count"],
                                    "proprietary_units": merkle_data["public_units"],
                                },
                            ],
                        }
                    ]
                },
            },
            "verificationInstructions": {
                "cliVerify": (
                    f"cra-witness verify --bin {binary_path.name} "
                    f"--bundle {bundle_path.name} --pub-key odm_pub.pem --trusted-digests trusted.json"
                ),
                "mcpServer": "cra-witness mcp",
                "mcpTools": ["inspect_binary", "verify_bundle", "evaluate_cve_vex", "evaluate_release_policy", "generate_odm_kit"],
                "releaseStatus": f"experimental-mit-preview-{__version__}",
            },
            "scopeNotice": (
                "Proves DSSE signature integrity, binary SHA-256 identity, linker-map executable byte "
                "accounting, dead-stripped .o classification, and Merkle unit commitments. "
                "Does NOT alone establish runtime exploitability, active exploitation status (CRA Art. 14), "
                "or full EU CRA legal conformity."
            ),
        },
    }

    envelope = sign_dsse(statement, priv_pem, key_id)
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")

    openings_path.parent.mkdir(parents=True, exist_ok=True)
    openings_path.write_text(
        json.dumps(
            {
                "binary_name": binary_path.name,
                "binary_sha256": bin_info["sha256"],
                "merkle_root": merkle_data["merkle_root"],
                "openings_by_unit_id": merkle_data["private_openings"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    witness_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "binary_name": binary_path.name,
        "binary_path": str(binary_path),
        "binary_format": bin_info["format"],
        "binary_sha256": bin_info["sha256"],
        "binary_size_bytes": bin_info["file_size_bytes"],
        "binary_exec_bytes": total_exec_disk,
        "linker_format": parsed["linker_format"],
        "bundle_path": str(bundle_path),
        "private_openings_path": str(openings_path),
        "map_path": str(map_path),
        "build_ms": build_ms,
        "witness_overhead_ms": witness_ms,
        "accounted_exec_bytes": accounted_bytes,
        "sdk_runtime_bytes": sdk_runtime_bytes,
        "lto_opaque_bytes": lto_opaque_bytes,
        "exec_coverage_pct": coverage_pct,
        "third_party_live_bytes": third_party_live_bytes,
        "proprietary_live_bytes": prop_live_bytes,
        "proprietary_merkle_root": merkle_data["merkle_root"],
        "builder_trust_tier": prov["builderTrustTier"],
        "components_count": len(components),
        "components": [
            {
                "name": c["name"],
                "version": c["version"],
                "purl": c["purl"],
                "archive_sha256": c["hashes"][0]["content"],
                "archive_total_objects": int(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:archive_total_objects")
                ),
                "live_linked_objects_count": int(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:live_linked_objects_count")
                ),
                "dead_stripped_objects_count": int(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:dead_stripped_objects_count")
                ),
                "unreferenced_objects_count": int(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:unreferenced_objects_count")
                ),
                "dead_strip_reduction_pct": float(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:dead_strip_reduction_pct")
                ),
                "linked_exec_bytes": int(
                    next(p["value"] for p in c["properties"] if p["name"] == "cra-witness:linked_exec_bytes")
                ),
            }
            for c in components
        ],
    }


def wrap_link_command(
    compile_cmd: list[str],
    output_binary: Path,
    priv_pem: Path,
    pub_pem: Path | None,
    key_id: str,
    redact_secret: bytes,
    strip_binary: bool = True,
    component_overrides: dict[str, dict[str, str]] | None = None,
    archive_search_dirs: list[Path] | None = None,
    c_stdin_code: str | None = None,
    ar_bin: str | None = None,
) -> dict[str, Any]:
    """Wraps a compiler or direct ld/ld.lld link step, generates platform map, strips if requested, and attests."""
    output_binary.parent.mkdir(parents=True, exist_ok=True)
    map_path = output_binary.with_suffix(".ld.map")
    cmd = list(compile_cmd)

    cmd_str = " ".join(cmd)
    exe_name = Path(cmd[0]).name
    is_direct_ld = exe_name.endswith("-ld") or exe_name == "ld" or (len(cmd) > 1 and cmd[1] == "ld.lld")
    is_elf_target = is_direct_ld or any(tok in cmd_str for tok in ("none-eabi", "linux-gnu", "musl", "riscv", "ld.lld", "gcc"))

    map_flag = f"-Map={map_path}" if is_direct_ld else (f"-Wl,-Map={map_path}" if is_elf_target else f"-Wl,-map,{map_path}")

    if "-o" in cmd:
        oi = cmd.index("-o")
        cmd[oi + 1] = str(output_binary)
    else:
        cmd.extend(["-o", str(output_binary)])

    insert_at = 2 if (len(cmd) > 1 and cmd[1] == "ld.lld") else 1
    cmd.insert(insert_at, map_flag)

    t_build = time.perf_counter()
    subprocess.run(cmd, input=c_stdin_code, text=c_stdin_code is not None, check=True)
    if strip_binary and not is_elf_target:
        strip_bin = "/usr/bin/strip" if Path("/usr/bin/strip").exists() else "strip"
        subprocess.run([strip_bin, str(output_binary)], check=True)
    build_ms = round((time.perf_counter() - t_build) * 1000.0, 2)

    return attest_artifacts(
        binary_path=output_binary,
        map_path=map_path,
        priv_pem=priv_pem,
        pub_pem=pub_pem,
        key_id=key_id,
        redact_secret=redact_secret,
        component_overrides=component_overrides,
        archive_search_dirs=archive_search_dirs,
        build_ms=build_ms,
        ar_bin=ar_bin,
    )
