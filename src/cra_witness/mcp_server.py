"""Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for cra-witness."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from .acceptance import evaluate_release_policy
from .binary_inspect import inspect_binary_executable_bytes
from .odm_kit import generate_odm_onboarding_kit
from .verifier import evaluate_cve_vex, verify_bundle

SERVER_INFO = {"name": "cra-witness-mcp", "version": "0.3.1"}

TOOLS = [
    {
        "name": "inspect_binary",
        "description": "Inspect on-disk ELF32/ELF64 or Mach-O binary headers, SHA-256, and true executable instruction bytes.",
        "inputSchema": {
            "type": "object",
            "properties": {"binary_path": {"type": "string"}},
            "required": ["binary_path"],
        },
    },
    {
        "name": "verify_bundle",
        "description": "Run 5-pillar independent verification on a firmware binary and .cra-witness.dsse.json bundle (with optional Sigstore Fulcio/Rekor verification) without ODM source.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string"},
                "bundle_path": {"type": "string"},
                "pub_key_path": {"type": "string"},
                "trusted_digests_path": {"type": "string"},
                "strict_trusted_digests": {"type": "boolean"},
                "selective_opening_path": {"type": "string"},
                "sigstore_bundle_path": {"type": "string"},
                "fulcio_ca_path": {"type": "string"},
                "rekor_pub_path": {"type": "string"},
                "require_hosted_runner": {"type": "boolean"},
                "require_builder_tier": {"type": "integer", "minimum": 1, "maximum": 3},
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
                "bundle_path": {"type": "string"},
                "pub_key_path": {"type": "string"},
                "binary_path": {"type": "string"},
                "cve_id": {"type": "string"},
                "component_query": {"type": "string"},
                "affected_objects": {"type": "array", "items": {"type": "string"}},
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
                "product_family": {"type": "string"},
                "build_system": {"type": "string"},
                "buyer_org": {"type": "string"},
                "odm_org": {"type": "string"},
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
                "binary_path": {"type": "string"},
                "bundle_path": {"type": "string"},
                "policy_path": {"type": "string"},
                "pub_key_path": {"type": "string"},
                "sigstore_bundle_path": {"type": "string"},
                "fulcio_ca_path": {"type": "string"},
                "rekor_pub_path": {"type": "string"},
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
