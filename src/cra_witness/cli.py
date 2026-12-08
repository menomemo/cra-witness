"""Command-line interface for cra-witness (Experimental MIT Preview)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._version import __version__
from .acceptance import evaluate_release_policy, render_acceptance_markdown
from .attestor import attest_artifacts, wrap_link_command
from .binary_inspect import inspect_binary_executable_bytes
from .crypto_dsse import generate_ecdsa_p256_keypair
from .odm_kit import generate_odm_onboarding_kit
from .quickstart_demo import run_quickstart_demo
from .verifier import evaluate_cve_vex, verify_bundle


def _load_json(path_str: str | None) -> dict | None:
    if not path_str:
        return None
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def cli_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cra-witness",
        description=f"Zero-source firmware build witness & confidential supply-chain attestation CLI (v{__version__} MIT Preview)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate ECDSA P-256 signing keypair")
    p_gen.add_argument("--priv-out", required=True)
    p_gen.add_argument("--pub-out", required=True)

    p_insp = sub.add_parser("inspect-binary", help="Inspect ELF32/64 or Mach-O executable bytes on disk")
    p_insp.add_argument("--bin", required=True)

    p_att = sub.add_parser("attest", help="Attest existing firmware binary + GNU ld / LLVM lld / Apple ld64 map")
    p_att.add_argument("--bin", required=True)
    p_att.add_argument("--map", required=True)
    p_att.add_argument("--priv-key", required=True)
    p_att.add_argument("--pub-key", default=None)
    p_att.add_argument("--key-id", default="odm-ci-p256-01")
    p_att.add_argument("--out", default=None, help="Output .cra-witness.dsse.json path")
    p_att.add_argument("--openings-out", default=None, help="Private RFC 6962 selective-opening vault path")
    p_att.add_argument("--compile-commands", default=None)
    p_att.add_argument("--archive-dir", action="append", default=[], help="Archive search directory (repeatable)")
    p_att.add_argument("--overrides", default=None, help="Optional JSON file mapping archive filename/path -> metadata")
    p_att.add_argument("--secret-seed", default="odm-ci-redaction-key")
    p_att.add_argument("--ar-bin", default=None, help="Optional ar binary path (e.g., arm-none-eabi-ar)")

    p_wrap = sub.add_parser("wrap", help="Wrap a compiler link command and emit a signed attestation bundle")
    p_wrap.add_argument("--out", required=True)
    p_wrap.add_argument("--priv-key", required=True)
    p_wrap.add_argument("--pub-key", default=None)
    p_wrap.add_argument("--key-id", default="odm-ci-p256-01")
    p_wrap.add_argument("--no-strip", action="store_true")
    p_wrap.add_argument("--archive-dir", action="append", default=[])
    p_wrap.add_argument("--overrides", default=None)
    p_wrap.add_argument("--secret-seed", default="odm-ci-redaction-key")
    p_wrap.add_argument("--ar-bin", default=None)
    p_wrap.add_argument("link_cmd", nargs=argparse.REMAINDER)

    p_ver = sub.add_parser("verify", help="Verify firmware binary + attestation bundle (5-pillar verification)")
    p_ver.add_argument("--bin", required=True)
    p_ver.add_argument("--bundle", required=True)
    p_ver.add_argument("--pub-key", default=None)
    p_ver.add_argument("--trusted-digests", default=None, help="JSON mapping archive/component -> SHA-256")
    p_ver.add_argument("--strict-trusted-digests", action="store_true")
    p_ver.add_argument("--opening", default=None, help="Optional selective opening JSON for one proprietary unit")
    p_ver.add_argument("--min-coverage", type=float, default=95.0)
    p_ver.add_argument("--max-lto-pct", type=float, default=5.0)
    p_ver.add_argument("--require-builder-tier", type=int, default=1, choices=[1, 2, 3])
    p_ver.add_argument("--sigstore-bundle", default=None, help="Optional Sigstore bundle v0.3 JSON path")
    p_ver.add_argument("--fulcio-ca", default=None, help="Fulcio CA root PEM for Sigstore verification")
    p_ver.add_argument("--rekor-pub", default=None, help="Optional Rekor public key PEM for SET verification")
    p_ver.add_argument("--trusted-builders", default=None, help="Optional JSON policy for Fulcio OIDC claims")
    p_ver.add_argument("--require-hosted-runner", action="store_true")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output (default)")

    p_disc = sub.add_parser("disclose-unit", help="Extract one unit's selective opening from private vault")
    p_disc.add_argument("--openings", required=True)
    p_disc.add_argument("--unit-id", required=True)
    p_disc.add_argument("--out", required=True)

    p_vex = sub.add_parser("vex", help="Evaluate CVE reachability against attested dead-stripped archive members")
    p_vex.add_argument("--bundle", required=True)
    p_vex.add_argument("--pub-key", default=None)
    p_vex.add_argument("--bin", default=None)
    p_vex.add_argument("--trusted-digests", default=None)
    p_vex.add_argument("--strict-trusted-digests", action="store_true")
    p_vex.add_argument("--sigstore-bundle", default=None)
    p_vex.add_argument("--fulcio-ca", default=None)
    p_vex.add_argument("--rekor-pub", default=None)
    p_vex.add_argument("--cve", required=True)
    p_vex.add_argument("--component", required=True)
    p_vex.add_argument("--affected-object", action="append", required=True)

    p_kit = sub.add_parser("odm-kit", help="Generate bilingual EN/ZH ODM CI integration kit")
    p_kit.add_argument("--product-family", required=True)
    p_kit.add_argument("--build-system", default="esp-idf", choices=["esp-idf", "zephyr", "cmake"])
    p_kit.add_argument("--buyer-org", default="EU Importer Brand")
    p_kit.add_argument("--odm-org", default="ODM Partner")

    p_acc = sub.add_parser("accept", help="Evaluate firmware binary + bundle against Acceptance-as-Code policy JSON")
    p_acc.add_argument("--bin", required=True)
    p_acc.add_argument("--bundle", required=True)
    p_acc.add_argument("--policy", required=True, help="Buyer release policy JSON path")
    p_acc.add_argument("--pub-key", default=None)
    p_acc.add_argument("--sigstore-bundle", default=None)
    p_acc.add_argument("--fulcio-ca", default=None)
    p_acc.add_argument("--rekor-pub", default=None)
    p_acc.add_argument("--markdown-out", default=None, help="Optional output path for Markdown acceptance receipt")
    p_acc.add_argument("--json", action="store_true", help="Emit JSON output (default)")

    p_demo = sub.add_parser("demo", help="Run self-contained out-of-the-box firmware witness & acceptance demonstration")
    p_demo.add_argument("--json", action="store_true", help="Emit full structured JSON proof")

    sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server")

    args = parser.parse_args(argv)

    if args.cmd == "keygen":
        fp = generate_ecdsa_p256_keypair(Path(args.priv_out), Path(args.pub_out))
        print(json.dumps({"spki_sha256": fp, "priv": args.priv_out, "pub": args.pub_out}, indent=2))
        return 0

    if args.cmd == "inspect-binary":
        print(json.dumps(inspect_binary_executable_bytes(Path(args.bin)), indent=2))
        return 0

    if args.cmd == "attest":
        res = attest_artifacts(
            binary_path=Path(args.bin),
            map_path=Path(args.map),
            priv_pem=Path(args.priv_key),
            pub_pem=Path(args.pub_key) if args.pub_key else None,
            key_id=args.key_id,
            redact_secret=args.secret_seed.encode("utf-8"),
            out_bundle_path=Path(args.out) if args.out else None,
            out_openings_path=Path(args.openings_out) if args.openings_out else None,
            component_overrides=_load_json(args.overrides),
            archive_search_dirs=[Path(p) for p in args.archive_dir],
            compile_commands_path=Path(args.compile_commands) if args.compile_commands else None,
            ar_bin=args.ar_bin,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "wrap":
        raw_cmd = list(args.link_cmd)
        if raw_cmd and raw_cmd[0] == "--":
            raw_cmd = raw_cmd[1:]
        if not raw_cmd:
            print("Error: wrap requires a linker command after '--'", file=sys.stderr)
            return 2
        res = wrap_link_command(
            compile_cmd=raw_cmd,
            output_binary=Path(args.out),
            priv_pem=Path(args.priv_key),
            pub_pem=Path(args.pub_key) if args.pub_key else None,
            key_id=args.key_id,
            redact_secret=args.secret_seed.encode("utf-8"),
            strip_binary=not args.no_strip,
            component_overrides=_load_json(args.overrides),
            archive_search_dirs=[Path(p) for p in args.archive_dir],
            ar_bin=args.ar_bin,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "verify":
        res = verify_bundle(
            binary_path=Path(args.bin),
            bundle_path=Path(args.bundle),
            pub_pem=Path(args.pub_key) if args.pub_key else None,
            expected_archive_digests=_load_json(args.trusted_digests),
            strict_trusted_digests=args.strict_trusted_digests,
            selective_opening=_load_json(args.opening),
            min_coverage_pct=args.min_coverage,
            max_lto_opaque_pct=args.max_lto_pct,
            require_builder_tier=args.require_builder_tier,
            sigstore_bundle=_load_json(args.sigstore_bundle),
            fulcio_ca_pem=Path(args.fulcio_ca) if args.fulcio_ca else None,
            rekor_pub_pem=Path(args.rekor_pub) if args.rekor_pub else None,
            require_hosted_runner=args.require_hosted_runner,
            trusted_builders=_load_json(args.trusted_builders),
        )
        print(json.dumps(res, indent=2))
        return 0 if res["overall_verdict"] == "PASS" else 1

    if args.cmd == "disclose-unit":
        vault = json.loads(Path(args.openings).read_text(encoding="utf-8"))
        opening = vault.get("openings_by_unit_id", {}).get(args.unit_id)
        if not opening:
            print(f"Unit id {args.unit_id} not found in vault", file=sys.stderr)
            return 1
        Path(args.out).write_text(json.dumps(opening, indent=2), encoding="utf-8")
        print(json.dumps({"exported_unit_id": args.unit_id, "out": args.out}, indent=2))
        return 0

    if args.cmd == "vex":
        vex_doc = evaluate_cve_vex(
            bundle_path=Path(args.bundle),
            pub_pem=Path(args.pub_key) if args.pub_key else None,
            cve_id=args.cve,
            component_query=args.component,
            affected_objects=args.affected_object,
            binary_path=Path(args.bin) if args.bin else None,
            expected_archive_digests=_load_json(args.trusted_digests),
            strict_trusted_digests=args.strict_trusted_digests,
            sigstore_bundle=_load_json(args.sigstore_bundle),
            fulcio_ca_pem=Path(args.fulcio_ca) if args.fulcio_ca else None,
            rekor_pub_pem=Path(args.rekor_pub) if args.rekor_pub else None,
        )
        print(json.dumps(vex_doc, indent=2))
        return 0

    if args.cmd == "odm-kit":
        kit = generate_odm_onboarding_kit(
            product_family=args.product_family,
            build_system=args.build_system,
            buyer_org=args.buyer_org,
            odm_org=args.odm_org,
        )
        print(json.dumps(kit, indent=2))
        return 0

    if args.cmd == "accept":
        policy_obj = _load_json(args.policy) or {}
        rep = evaluate_release_policy(
            binary_path=Path(args.bin),
            bundle_path=Path(args.bundle),
            policy=policy_obj,
            pub_pem=Path(args.pub_key) if args.pub_key else None,
            sigstore_bundle=_load_json(args.sigstore_bundle),
            fulcio_ca_pem=Path(args.fulcio_ca) if args.fulcio_ca else None,
            rekor_pub_pem=Path(args.rekor_pub) if args.rekor_pub else None,
        )
        if args.markdown_out:
            Path(args.markdown_out).write_text(render_acceptance_markdown(rep), encoding="utf-8")
        print(json.dumps(rep, indent=2))
        return 0 if rep["decision"] == "ACCEPT" else 1

    if args.cmd == "demo":
        res = run_quickstart_demo()
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"cra-witness v{res['cra_witness_version']} Quickstart Demo [{res['execution_origin']}]")
            print(f"- Binary: {res['binary_format']} | Linker: {res['linker_format']} | Exec coverage: {res['exec_coverage_pct']}%")
            print(f"- Zero source leak: {res['zero_source_leak']} (proprietary sources exported: {res['proprietary_sources_exported']})")
            print(f"- Clean drop decision: {res['clean_release_decision']} (dead-stripped VEX state: {res['dead_stripped_vex_state']})")
            print(f"- Tampered archive negative check: {res['tampered_archive_decision']}")
        return 0 if res.get("all_assertions_passed") else 1

    if args.cmd == "mcp":
        from .mcp_server import main as mcp_main

        return mcp_main()

    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
