"""Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for cra-witness."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from ._version import __version__
from .acceptance import evaluate_release_policy
from .binary_inspect import inspect_binary_executable_bytes
from .odm_kit import generate_odm_onboarding_kit
from .verifier import evaluate_cve_vex, verify_bundle

SERVER_INFO = {"name": "cra-witness-mcp", "version": __version__}

TOOLS = [
    {
        "name": "inspect_binary",
        "description": "Inspect on-disk ELF32/ELF64 or Mach-O binary headers, SHA-256, and true executable instruction bytes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to compiled ELF32/ELF64 or Mach-O firmware binary on disk.",
                }
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "verify_bundle",
        "description": "Run 5-pillar independent verification on a firmware binary and .cra-witness.dsse.json bundle (with optional Sigstore Fulcio/Rekor verification) without ODM source.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to compiled firmware binary (.elf or Mach-O).",
                },
                "bundle_path": {
                    "type": "string",
                    "description": "Path to signed .cra-witness.dsse.json attestation envelope.",
                },
                "pub_key_path": {
                    "type": "string",
                    "description": "Path to ECDSA P-256 SPKI public key PEM (optional if verifying via sigstore_bundle_path).",
                },
                "trusted_digests_path": {
                    "type": "string",
                    "description": "Path to JSON mapping archive filename, component name, or PURL to expected SHA-256 digest.",
                },
                "strict_trusted_digests": {
                    "type": "boolean",
                    "description": "Fail verification if any non-runtime linked archive lacks a matching digest in trusted_digests_path.",
                },
                "selective_opening_path": {
                    "type": "string",
                    "description": "Path to single-unit RFC 6962 selective opening JSON exported via disclose-unit.",
                },
                "sigstore_bundle_path": {
                    "type": "string",
                    "description": "Path to offline Sigstore Bundle v0.3 JSON file.",
                },
                "fulcio_ca_path": {
                    "type": "string",
                    "description": "Path to Fulcio root CA certificate PEM (required when sigstore_bundle_path is provided).",
                },
                "rekor_pub_path": {
                    "type": "string",
                    "description": "Path to Rekor transparency log EC public key PEM for offline SET verification.",
                },
                "require_hosted_runner": {
                    "type": "boolean",
                    "description": "Require Fulcio OIDC runner_environment == 'github-hosted'.",
                },
                "require_builder_tier": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3,
                    "description": "Minimum builder trust tier required (1=self-asserted, 2=Fulcio OIDC, 3=Fulcio+Rekor).",
                },
            },
            "required": ["binary_path", "bundle_path"],
        },
    },
    {
        "name": "evaluate_cve_vex",
        "description": "Triage a CVE against verified linker-map .o reachability and emit CycloneDX 1.6 VEX JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_path": {
                    "type": "string",
                    "description": "Path to .cra-witness.dsse.json attestation envelope.",
                },
                "pub_key_path": {
                    "type": "string",
                    "description": "Path to ECDSA P-256 public key PEM.",
                },
                "binary_path": {
                    "type": "string",
                    "description": "Optional firmware binary path to run full binary verification before VEX evaluation.",
                },
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier to record in the generated CycloneDX 1.6 VEX document.",
                },
                "component_query": {
                    "type": "string",
                    "description": "Substring matching the third-party component name or PURL (e.g., 'mbedtls' or 'chacha').",
                },
                "affected_objects": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Object member filenames (e.g., ['pkcs12_legacy.c.o']) implicated by the CVE.",
                },
            },
            "required": ["bundle_path", "cve_id", "component_query", "affected_objects"],
        },
    },
    {
        "name": "generate_odm_kit",
        "description": "Generate bilingual EN/ZH CI integration kit for onboarding an ODM without source disclosure.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "product_family": {
                    "type": "string",
                    "description": "Hardware product family or SKU identifier.",
                },
                "build_system": {
                    "type": "string",
                    "description": "Target build system: 'esp-idf', 'zephyr', or 'cmake'.",
                },
                "buyer_org": {
                    "type": "string",
                    "description": "Importing EU brand or buyer organization name.",
                },
                "odm_org": {
                    "type": "string",
                    "description": "ODM or firmware supplier organization name.",
                },
            },
            "required": ["product_family"],
        },
    },
    {
        "name": "evaluate_release_policy",
        "description": "Evaluate a firmware binary and .cra-witness.dsse.json bundle against a declarative Acceptance-as-Code policy JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {
                    "type": "string",
                    "description": "Path to compiled firmware binary (.elf or Mach-O).",
                },
                "bundle_path": {
                    "type": "string",
                    "description": "Path to signed .cra-witness.dsse.json attestation envelope.",
                },
                "policy_path": {
                    "type": "string",
                    "description": "Path to buyer Acceptance-as-Code policy JSON file.",
                },
                "pub_key_path": {
                    "type": "string",
                    "description": "Path to ECDSA P-256 public key PEM (optional if verifying via sigstore_bundle_path).",
                },
                "sigstore_bundle_path": {
                    "type": "string",
                    "description": "Path to offline Sigstore Bundle v0.3 JSON file.",
                },
                "fulcio_ca_path": {
                    "type": "string",
                    "description": "Path to Fulcio root CA certificate PEM.",
                },
                "rekor_pub_path": {
                    "type": "string",
                    "description": "Path to Rekor public key PEM.",
                },
            },
            "required": ["binary_path", "bundle_path", "policy_path"],
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "inspect_binary":
        return inspect_binary_executable_bytes(Path(args["binary_path"]))
    if name == "verify_bundle":
        td = json.loads(Path(args["trusted_digests_path"]).read_text("utf-8")) if args.get("trusted_digests_path") else None
        so = json.loads(Path(args["selective_opening_path"]).read_text("utf-8")) if args.get("selective_opening_path") else None
        sb = json.loads(Path(args["sigstore_bundle_path"]).read_text("utf-8")) if args.get("sigstore_bundle_path") else None
        return verify_bundle(
            binary_path=Path(args["binary_path"]),
            bundle_path=Path(args["bundle_path"]),
            pub_pem=Path(args["pub_key_path"]) if args.get("pub_key_path") else None,
            expected_archive_digests=td,
            strict_trusted_digests=bool(args.get("strict_trusted_digests", False)),
            selective_opening=so,
            require_builder_tier=int(args.get("require_builder_tier", 1)),
            sigstore_bundle=sb,
            fulcio_ca_pem=Path(args["fulcio_ca_path"]) if args.get("fulcio_ca_path") else None,
            rekor_pub_pem=Path(args["rekor_pub_path"]) if args.get("rekor_pub_path") else None,
            require_hosted_runner=bool(args.get("require_hosted_runner", False)),
        )
    if name == "evaluate_cve_vex":
        return evaluate_cve_vex(
            bundle_path=Path(args["bundle_path"]),
            pub_pem=Path(args["pub_key_path"]) if args.get("pub_key_path") else None,
            cve_id=args["cve_id"],
            component_query=args["component_query"],
            affected_objects=list(args["affected_objects"]),
            binary_path=Path(args["binary_path"]) if args.get("binary_path") else None,
        )
    if name == "generate_odm_kit":
        return generate_odm_onboarding_kit(
            product_family=args["product_family"],
            build_system=args.get("build_system", "esp-idf"),
            buyer_org=args.get("buyer_org", "EU Importer Brand"),
            odm_org=args.get("odm_org", "ODM Partner"),
        )
    if name == "evaluate_release_policy":
        policy_obj = json.loads(Path(args["policy_path"]).read_text("utf-8"))
        sb = json.loads(Path(args["sigstore_bundle_path"]).read_text("utf-8")) if args.get("sigstore_bundle_path") else None
        return evaluate_release_policy(
            binary_path=Path(args["binary_path"]),
            bundle_path=Path(args["bundle_path"]),
            policy=policy_obj,
            pub_pem=Path(args["pub_key_path"]) if args.get("pub_key_path") else None,
            sigstore_bundle=sb,
            fulcio_ca_pem=Path(args["fulcio_ca_path"]) if args.get("fulcio_ca_path") else None,
            rekor_pub_pem=Path(args["rekor_pub_path"]) if args.get("rekor_pub_path") else None,
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": SERVER_INFO,
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            payload = _call_tool(tname, targs)
            result = {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}
        except Exception as exc:
            result = {"content": [{"type": "text", "text": f"Tool error: {exc}"}], "isError": True}
    else:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

    if req_id is None:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def main() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
