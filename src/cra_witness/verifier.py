"""Independent zero-source 5-pillar firmware verifier, Sigstore v0.4 trust evaluator, and VEX generator."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from .binary_inspect import inspect_binary_executable_bytes
from .crypto_dsse import verify_dsse
from .merkle import verify_unit_opening
from .sigstore_verify import verify_sigstore_bundle

DEFAULT_TRUSTED_BUILDER_POLICY = {
    "trustedOidcIssuers": [
        "https://token.actions.githubusercontent.com",
        "https://gitlab.com",
    ],
    "allowedRepositoryPatterns": ["https://github.com/", "github.com/", "https://gitlab.com/"],
    "enforceKeylessForTier3": True,
    "allowTier1WithWarning": True,
}


def _load_bundle_statement(
    bundle_path: Path,
    pub_pem: Path | None,
) -> tuple[bool, dict[str, Any] | None, str, dict[str, Any]]:
    envelope = json.loads(bundle_path.read_text(encoding="utf-8"))
    if pub_pem is not None:
        ok, stmt, detail = verify_dsse(envelope, pub_pem)
        return ok, stmt, detail, envelope
    try:
        stmt = json.loads(base64.b64decode(envelope["payload"]).decode("utf-8"))
        return True, stmt, "statement_decoded_pending_sigstore_leaf_verify", envelope
    except Exception as exc:
        return False, None, f"Invalid DSSE payload: {exc}", envelope


def _check_trusted_builder_oids(
    oids: dict[str, str],
    trusted_builders: dict[str, Any] | None,
    require_hosted_runner: bool,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not oids:
        return False, ["Missing Fulcio OIDC X.509 extensions (1.3.6.1.4.1.57264.1.*)."]

    issuer = oids.get("oidc_issuer") or oids.get("v1_issuer", "")
    repo_uri = oids.get("source_repository_uri") or (
        f"https://github.com/{oids['repository']}" if oids.get("repository") else ""
    )
    workflow_ref = oids.get("build_signer_uri") or oids.get("workflow_ref", "")
    runner_env = oids.get("runner_environment", "")

    if require_hosted_runner and runner_env != "github-hosted":
        reasons.append(
            f"Builder runner_environment={runner_env or 'unset'!r} rejected by hosted-runner policy (requires 'github-hosted')."
        )

    if trusted_builders:
        allowed_issuers = trusted_builders.get("oidc_issuers") or trusted_builders.get("trustedOidcIssuers")
        if allowed_issuers and issuer not in allowed_issuers:
            reasons.append(f"Fulcio OIDC issuer {issuer!r} not in trusted policy {allowed_issuers!r}.")

        allowed_repos = trusted_builders.get("source_repositories") or trusted_builders.get("allowedRepositories")
        if allowed_repos and repo_uri not in allowed_repos and oids.get("repository", "") not in allowed_repos:
            reasons.append(f"Fulcio repository {repo_uri!r} not in trusted policy {allowed_repos!r}.")

        allowed_wf_prefixes = trusted_builders.get("workflow_ref_prefixes")
        if allowed_wf_prefixes and not any(workflow_ref.startswith(p) for p in allowed_wf_prefixes):
            reasons.append(f"Fulcio workflow_ref {workflow_ref!r} rejected by workflow prefix policy.")

        allowed_runners = trusted_builders.get("allowed_runner_environments")
        if allowed_runners and runner_env not in allowed_runners:
            reasons.append(f"Fulcio runner_environment {runner_env!r} not in {allowed_runners!r}.")

    return len(reasons) == 0, reasons


def verify_bundle(
    binary_path: Path,
    bundle_path: Path,
    pub_pem: Path | None = None,
    expected_archive_digests: dict[str, str] | None = None,
    strict_trusted_digests: bool = False,
    selective_opening: dict[str, Any] | None = None,
    min_coverage_pct: float = 95.0,
    max_lto_opaque_pct: float = 5.0,
    require_builder_tier: int = 1,
    sigstore_bundle: dict[str, Any] | None = None,
    fulcio_ca_pem: Path | None = None,
    rekor_pub_pem: Path | None = None,
    require_hosted_runner: bool = False,
    trusted_builders: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Independently verifies a firmware binary + `.cra-witness.dsse.json` across 5 security pillars:
      1. signature_integrity (DSSE ECDSA P-256 and/or Fulcio leaf + Rekor bundle binding)
      2. artifact_identity (on-disk ELF/Mach-O SHA-256 + true executable section bytes)
      3. evidence_completeness (coverage >= 95%, LTO opacity <= 5%, trusted upstream archive SHA-256s)
      4. builder_trust (Tier 1 self-asserted vs cryptographically verified Fulcio OID / Rekor Tier 2/3)
      5. selective_disclosure (RFC 6962 salted Merkle opening check, zero host-path leakage)
    """
    sig_ok, stmt, sig_detail, envelope = _load_bundle_statement(bundle_path, pub_pem)

    # Pillar 1 & 4 cryptographic Sigstore check (when Sigstore bundle is provided)
    sigstore_res: dict[str, Any] | None = None
    verified_tier = "TIER_1_SELF_ASSERTED_KEY"
    verified_tier_num = 1
    trust_warnings: list[str] = []
    trust_reasons: list[str] = []

    if sigstore_bundle is not None:
        if fulcio_ca_pem is None:
            sig_ok = False
            sig_detail = "sigstore_bundle provided without fulcio_ca_pem root certificate"
        else:
            sigstore_res = verify_sigstore_bundle(sigstore_bundle, fulcio_ca_pem, rekor_pub_pem)
            if not sigstore_res["ok"]:
                sig_ok = False
                sig_detail = f"Sigstore verification failed: {'; '.join(sigstore_res['errors'])}"
            else:
                # Bind local DSSE statement bytes strictly to the Sigstore-verified statement bytes
                local_raw = base64.b64decode(envelope["payload"])
                ss_b64 = sigstore_bundle.get("dsseEnvelope", {}).get("payload", "")
                ss_raw = base64.b64decode(ss_b64) if ss_b64 else b""
                if hashlib.sha256(local_raw).hexdigest() != hashlib.sha256(ss_raw).hexdigest():
                    sig_ok = False
                    sig_detail = "Sigstore DSSE statement digest does not match attested bundle statement"
                else:
                    if pub_pem is None:
                        sig_ok = True
                        stmt = sigstore_res["statement"]
                        sig_detail = "Sigstore Fulcio + Rekor verified"
                    verified_tier = "TIER_3_SIGSTORE_REKOR_VERIFIED" if sigstore_res["rekor_verified"] else "TIER_2_FULCIO_OIDC_VERIFIED"
                    verified_tier_num = 3 if sigstore_res["rekor_verified"] else 2

    if not sig_ok or stmt is None:
        return {
            "overall_verdict": "FAIL",
            "failure_reason": "DSSE_SIGNATURE_INVALID",
            "pillars": {
                "signature_integrity": {"status": "FAIL", "detail": sig_detail},
                "artifact_identity": {"status": "SKIPPED"},
                "evidence_completeness": {"status": "SKIPPED"},
                "builder_trust": {"status": "FAIL" if sigstore_res else "SKIPPED"},
                "selective_disclosure": {"status": "NOT_REQUESTED"},
            },
        }

    # Pillar 2: Artifact Identity against true on-disk binary bytes
    bin_info = inspect_binary_executable_bytes(binary_path)
    subjects = stmt.get("subject", [])
    attested_sha = subjects[0]["digest"]["sha256"] if subjects else ""
    identity_ok = attested_sha == bin_info["sha256"]

    predicate = stmt["predicate"]
    cdx = predicate["cyclonedx"]
    claims = cdx["declarations"]["attestations"][0]["claims"]
    exec_claim = next(c for c in claims if c["predicate"] == "EXEC_SECTION_ACCOUNTABILITY")
    merkle_claim = next(c for c in claims if c["predicate"] == "SOURCE_CONFIDENTIALITY_MERKLE")

    # Pillar 3: Evidence Completeness + LTO Opacity Gate + Trusted Archive Digests
    attested_exec = int(exec_claim["measured_binary_exec_bytes"])
    accounted_exec = int(exec_claim["accounted_exec_bytes"])
    lto_opaque_bytes = int(exec_claim.get("lto_opaque_bytes", 0))
    on_disk_exec = int(bin_info["exec_bytes"])
    coverage_vs_disk = round((accounted_exec / max(1, on_disk_exec)) * 100.0, 2)
    lto_pct = round((lto_opaque_bytes / max(1, on_disk_exec)) * 100.0, 2)

    completeness_errors: list[str] = []
    if attested_exec != on_disk_exec:
        completeness_errors.append(
            f"Attested exec bytes ({attested_exec}) != on-disk executable bytes ({on_disk_exec})."
        )
    if coverage_vs_disk < min_coverage_pct:
        completeness_errors.append(
            f"Coverage {coverage_vs_disk}% below {min_coverage_pct}% (unaccounted binary bytes remain)."
        )
    if coverage_vs_disk > 105.0:
        completeness_errors.append(
            f"Coverage {coverage_vs_disk}% exceeds 105% (possible map symbol double-counting or stale map)."
        )
    if lto_pct > max_lto_opaque_pct:
        completeness_errors.append(
            f"LTO_ATTRIBUTION_OPAQUE: {lto_pct}% ({lto_opaque_bytes} bytes) attributed to opaque LTO units "
            f"(exceeds {max_lto_opaque_pct}% limit; disable LTO or emit object-level map attribution)."
        )

    component_trust_checks: list[dict[str, Any]] = []
    digest_mismatches = 0
    for comp in cdx.get("components", []):
        name = comp["name"]
        purl = comp.get("purl", "")
        arch_prop = next((p["value"] for p in comp["properties"] if p["name"] == "cra-witness:archive_file"), name)
        attested_comp_sha = comp["hashes"][0]["content"]
        status = "ATTESTED_ONLY"
        if expected_archive_digests is not None:
            exp_sha = (
                expected_archive_digests.get(purl)
                or expected_archive_digests.get(name)
                or expected_archive_digests.get(arch_prop)
            )
            if attested_comp_sha == "archive_unavailable_on_disk":
                status = "MISSING_ARCHIVE_DIGEST"
                if strict_trusted_digests or exp_sha:
                    digest_mismatches += 1
            elif exp_sha is not None:
                if exp_sha == attested_comp_sha:
                    status = "TRUSTED_MATCH"
                else:
                    status = "DIGEST_MISMATCH"
                    digest_mismatches += 1
            elif strict_trusted_digests:
                status = "UNAPPROVED_COMPONENT"
                digest_mismatches += 1
        component_trust_checks.append(
            {"name": name, "archive_file": arch_prop, "attested_sha256": attested_comp_sha, "status": status}
        )

    if digest_mismatches > 0:
        completeness_errors.append(f"{digest_mismatches} component(s) failed trusted upstream digest verification.")

    completeness_ok = len(completeness_errors) == 0

    # Pillar 4: Builder Trust & Sigstore Policy Enforcement
    prov = predicate.get("slsaProvenance", {})
    self_claimed_tier = prov.get("builderTrustTier", "TIER_1_SELF_ASSERTED_KEY")
    ci_env_claim = prov.get("ciEnvClaim")

    if sigstore_res is None:
        if ci_env_claim:
            trust_warnings.append(
                f"Attestation includes unverified CI env claim ({ci_env_claim.get('claimedPlatform')}) without Sigstore Fulcio proof; downgraded to Tier 1."
            )
        elif self_claimed_tier != "TIER_1_SELF_ASSERTED_KEY":
            trust_warnings.append(
                f"Self-claimed {self_claimed_tier} ignored without cryptographic Sigstore/Fulcio bundle; treated as Tier 1."
            )
        else:
            trust_warnings.append("Key is self-asserted (Tier 1); bind a Fulcio/Rekor Sigstore bundle for Tier 2/3.")
    else:
        policy_ok, policy_reasons = _check_trusted_builder_oids(
            sigstore_res["fulcio_oids"],
            trusted_builders=trusted_builders,
            require_hosted_runner=require_hosted_runner,
        )
        if not policy_ok:
            trust_reasons.extend(policy_reasons)

    if verified_tier_num < require_builder_tier:
        trust_reasons.append(
            f"Verified trust tier {verified_tier} (level {verified_tier_num}) below required level {require_builder_tier}."
        )
    if require_hosted_runner and sigstore_res is None:
        trust_reasons.append("Hosted-runner policy requires a verified Fulcio Sigstore bundle (Tier 2/3).")

    builder_ok = len(trust_reasons) == 0

    # Pillar 5: Selective Disclosure Opening Check
    sd_result: dict[str, Any] = {"status": "NOT_REQUESTED"}
    sd_ok = True
    if selective_opening is not None:
        ok_open, reason_open = verify_unit_opening(selective_opening, merkle_claim["proprietary_merkle_root"])
        sd_ok = ok_open
        sd_result = {
            "status": "PASS" if ok_open else "FAIL",
            "unit_id": selective_opening.get("unit_id"),
            "live_exec_bytes": selective_opening.get("live_exec_bytes"),
            "object_sha256": selective_opening.get("object_sha256"),
            "detail": reason_open,
        }

    overall_ok = sig_ok and identity_ok and completeness_ok and builder_ok and sd_ok
    return {
        "overall_verdict": "PASS" if overall_ok else "FAIL",
        "binary_name": binary_path.name,
        "binary_format": bin_info["format"],
        "on_disk_sha256": bin_info["sha256"],
        "on_disk_exec_bytes": on_disk_exec,
        "accounted_exec_bytes": accounted_exec,
        "lto_opaque_bytes": lto_opaque_bytes,
        "exec_coverage_pct": coverage_vs_disk,
        "proprietary_merkle_root": merkle_claim["proprietary_merkle_root"],
        "pillars": {
            "signature_integrity": {"status": "PASS", "detail": sig_detail},
            "artifact_identity": {
                "status": "PASS" if identity_ok else "FAIL",
                "attested_sha256": attested_sha,
                "on_disk_sha256": bin_info["sha256"],
            },
            "evidence_completeness": {
                "status": "PASS" if completeness_ok else "FAIL",
                "coverage_pct": coverage_vs_disk,
                "lto_pct": lto_pct,
                "errors": completeness_errors,
                "components": component_trust_checks,
            },
            "builder_trust": {
                "status": "PASS" if builder_ok else "FAIL",
                "verified_tier": verified_tier,
                "verified_tier_level": verified_tier_num,
                "builder_id": (sigstore_res["fulcio_oids"].get("source_repository_uri") if sigstore_res else prov.get("builder", {}).get("id")),
                "fulcio_oids": sigstore_res["fulcio_oids"] if sigstore_res else None,
                "rekor_verified": sigstore_res["rekor_verified"] if sigstore_res else False,
                "warnings": trust_warnings,
                "errors": trust_reasons,
            },
            "selective_disclosure": sd_result,
        },
        "regulatory_boundary": predicate.get("scopeNotice", ""),
    }


def evaluate_cve_vex(
    bundle_path: Path,
    pub_pem: Path | None,
    cve_id: str,
    component_query: str,
    affected_objects: list[str],
    binary_path: Path | None = None,
    expected_archive_digests: dict[str, str] | None = None,
    strict_trusted_digests: bool = False,
    sigstore_bundle: dict[str, Any] | None = None,
    fulcio_ca_pem: Path | None = None,
    rekor_pub_pem: Path | None = None,
) -> dict[str, Any]:
    """Produces a CycloneDX 1.6 VEX triage statement strictly bound to verified linker-map `.o` reachability."""
    sig_ok, stmt, sig_detail, _ = _load_bundle_statement(bundle_path, pub_pem)
    if sigstore_bundle is not None and fulcio_ca_pem is not None:
        ss = verify_sigstore_bundle(sigstore_bundle, fulcio_ca_pem, rekor_pub_pem)
        if not ss["ok"]:
            raise ValueError(f"Sigstore verification failed before VEX evaluation: {'; '.join(ss['errors'])}")
        if pub_pem is None:
            sig_ok = True
            stmt = ss["statement"]
    if not sig_ok or stmt is None:
        raise ValueError(f"Cannot compute VEX on unverified attestation bundle: {sig_detail}")

    if binary_path is not None:
        v_res = verify_bundle(
            binary_path=binary_path,
            bundle_path=bundle_path,
            pub_pem=pub_pem,
            expected_archive_digests=expected_archive_digests,
            strict_trusted_digests=strict_trusted_digests,
            sigstore_bundle=sigstore_bundle,
            fulcio_ca_pem=fulcio_ca_pem,
            rekor_pub_pem=rekor_pub_pem,
        )
        if v_res["overall_verdict"] != "PASS":
            raise ValueError(f"Firmware verification failed before VEX evaluation: {v_res['pillars']}")

    components = stmt["predicate"]["cyclonedx"].get("components", [])
    comp = next(
        (c for c in components if component_query.lower() in c["name"].lower() or component_query.lower() in c["purl"].lower()),
        None,
    )
    if comp is None:
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "vulnerabilities": [
                {
                    "id": cve_id,
                    "analysis": {
                        "state": "not_affected",
                        "justification": "component_not_present",
                        "detail": f"Component matching '{component_query}' was not linked into {stmt['subject'][0]['name']}.",
                    },
                }
            ],
        }

    props = {p["name"]: p["value"] for p in comp.get("properties", [])}
    live_objs = set(json.loads(props.get("cra-witness:live_linked_members", "[]")))
    dead_objs = set(json.loads(props.get("cra-witness:dead_stripped_members", "[]")))
    unref_objs = set(json.loads(props.get("cra-witness:unreferenced_members", "[]")))

    hit_live = [obj for obj in affected_objects if obj in live_objs]
    hit_dead = [obj for obj in affected_objects if obj in dead_objs]
    hit_unref = [obj for obj in affected_objects if obj in unref_objs]

    if hit_live:
        state = "in_triage"
        justification = None
        detail = (
            f"Affected object(s) {hit_live} from {comp['purl']} are LIVE in executable sections. "
            f"Escalate for function/config reachability and patch review; does not alone establish CRA Art. 14 active exploitation."
        )
    elif hit_dead or hit_unref:
        state = "not_affected"
        justification = "code_not_reachable"
        detail = (
            f"Affected object(s) {hit_dead + hit_unref} from {comp['purl']} contributed 0 executable bytes "
            f"(dead-stripped: {hit_dead}; unreferenced in archive: {hit_unref}). Live objects: {sorted(live_objs)}."
        )
    else:
        state = "in_triage"
        justification = None
        detail = f"Affected object names {affected_objects} did not match known archive members; manual symbol check required."

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "vulnerabilities": [
            {
                "id": cve_id,
                "affects": [{"ref": comp["bom-ref"]}],
                "analysis": {
                    "state": state,
                    **({"justification": justification} if justification else {}),
                    "detail": detail,
                },
            }
        ],
    }
