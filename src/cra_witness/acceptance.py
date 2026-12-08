"""Declarative Acceptance-as-Code policy gate for incoming firmware release artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._version import __version__
from .verifier import _load_bundle_statement, evaluate_cve_vex, verify_bundle

DEFAULT_ACCEPTANCE_POLICY: dict[str, Any] = {
    "policy_id": "cra-witness-default-release-gate-v1",
    "policy_name": "Default Firmware Release Acceptance Policy",
    "min_coverage_pct": 95.0,
    "max_lto_opaque_pct": 5.0,
    "require_builder_tier": 1,
    "require_hosted_runner": False,
    "strict_trusted_digests": False,
    "blocked_components": [],
    "vex_rules": [],
}


def _collect_verification_blocking_reasons(ver: dict[str, Any]) -> list[str]:
    reasons: list[str] = []
    if ver.get("failure_reason"):
        reasons.append(str(ver["failure_reason"]))
    pillars = ver.get("pillars", {})
    sig = pillars.get("signature_integrity", {})
    if sig.get("status") == "FAIL":
        reasons.append(f"Signature integrity failed: {sig.get('detail', 'invalid signature')}")
    ident = pillars.get("artifact_identity", {})
    if ident.get("status") == "FAIL":
        reasons.append(
            "Artifact identity mismatch: on-disk binary SHA-256 does not match attested DSSE subject."
        )
    comp = pillars.get("evidence_completeness", {})
    for err in comp.get("errors", []):
        reasons.append(str(err))
    btrust = pillars.get("builder_trust", {})
    for err in btrust.get("errors", []):
        reasons.append(str(err))
    sd = pillars.get("selective_disclosure", {})
    if sd.get("status") == "FAIL":
        reasons.append(f"Selective disclosure failed: {sd.get('detail', 'invalid Merkle opening')}")
    if not reasons and ver.get("overall_verdict") != "PASS":
        reasons.append("Firmware verification overall_verdict was FAIL.")
    return reasons


def evaluate_release_policy(
    binary_path: Path,
    bundle_path: Path,
    policy: dict[str, Any],
    pub_pem: Path | None = None,
    sigstore_bundle: dict[str, Any] | None = None,
    fulcio_ca_pem: Path | None = None,
    rekor_pub_pem: Path | None = None,
    selective_opening: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Evaluates a signed firmware drop against a buyer's declarative Acceptance-as-Code policy.

    Combines 5-pillar `verify_bundle` verification, blocked-component deny-lists,
    and per-CVE linker-map reachability VEX rules into a deterministic ACCEPT/REJECT verdict.
    """
    merged = dict(DEFAULT_ACCEPTANCE_POLICY)
    merged.update(policy or {})

    trusted_digests = merged.get("trusted_digests")
    trusted_builders = merged.get("trusted_builders")
    strict_digests = bool(merged.get("strict_trusted_digests", False))

    ver = verify_bundle(
        binary_path=binary_path,
        bundle_path=bundle_path,
        pub_pem=pub_pem,
        expected_archive_digests=trusted_digests,
        strict_trusted_digests=strict_digests,
        selective_opening=selective_opening,
        min_coverage_pct=float(merged.get("min_coverage_pct", 95.0)),
        max_lto_opaque_pct=float(merged.get("max_lto_opaque_pct", 5.0)),
        require_builder_tier=int(merged.get("require_builder_tier", 1)),
        sigstore_bundle=sigstore_bundle,
        fulcio_ca_pem=fulcio_ca_pem,
        rekor_pub_pem=rekor_pub_pem,
        require_hosted_runner=bool(merged.get("require_hosted_runner", False)),
        trusted_builders=trusted_builders,
    )

    blocking_reasons: list[str] = []
    warnings: list[str] = []
    pillars = ver.get("pillars", {})
    warnings.extend(pillars.get("builder_trust", {}).get("warnings", []))

    ver_gate = "PASS" if ver.get("overall_verdict") == "PASS" else "FAIL"
    if ver_gate == "FAIL":
        blocking_reasons.extend(_collect_verification_blocking_reasons(ver))

    sig_passed = pillars.get("signature_integrity", {}).get("status") == "PASS"
    id_passed = pillars.get("artifact_identity", {}).get("status") == "PASS"

    blocked_gate = "SKIPPED"
    vex_gate = "SKIPPED"
    vex_results: list[dict[str, Any]] = []
    blocked_matches: list[dict[str, str]] = []

    if sig_passed and id_passed:
        # Read attested CycloneDX components once signature integrity is verified
        _ok, stmt, _detail, _env = _load_bundle_statement(bundle_path, pub_pem)
        if stmt is None and sigstore_bundle is not None:
            import base64

            ss_b64 = sigstore_bundle.get("dsseEnvelope", {}).get("payload", "")
            if ss_b64:
                stmt = json.loads(base64.b64decode(ss_b64).decode("utf-8"))

        cdx_components = (stmt or {}).get("predicate", {}).get("cyclonedx", {}).get("components", [])
        blocked_terms = [str(b).strip().lower() for b in merged.get("blocked_components", []) if str(b).strip()]
        for comp in cdx_components:
            cname = str(comp.get("name", ""))
            cpurl = str(comp.get("purl", ""))
            for term in blocked_terms:
                if term in cname.lower() or term in cpurl.lower():
                    blocked_matches.append({"component": cname, "purl": cpurl, "matched_rule": term})
                    blocking_reasons.append(f"Blocked component present in firmware link map: {cname} ({cpurl}).")
        blocked_gate = "FAIL" if blocked_matches else "PASS"

        vex_rules = list(merged.get("vex_rules") or [])
        vex_failed = False
        for rule in vex_rules:
            cve_id = str(rule["cve_id"])
            component_q = str(rule["component"])
            affected_objs = [str(o) for o in rule.get("affected_objects", [])]
            fail_states = {str(s) for s in rule.get("fail_on_states", ["in_triage", "exploitable"])}
            vex_doc = evaluate_cve_vex(
                bundle_path=bundle_path,
                pub_pem=pub_pem,
                cve_id=cve_id,
                component_query=component_q,
                affected_objects=affected_objs,
                binary_path=None,  # Already verified above with full policy bounds
                sigstore_bundle=sigstore_bundle,
                fulcio_ca_pem=fulcio_ca_pem,
                rekor_pub_pem=rekor_pub_pem,
            )
            analysis = vex_doc["vulnerabilities"][0]["analysis"]
            state = analysis.get("state", "in_triage")
            rule_passed = state not in fail_states
            if not rule_passed:
                vex_failed = True
                blocking_reasons.append(
                    f"VEX gate failed for {cve_id} ({component_q}): state={state!r}. {analysis.get('detail', '')}"
                )
            vex_results.append(
                {
                    "cve_id": cve_id,
                    "component": component_q,
                    "affected_objects": affected_objs,
                    "state": state,
                    "justification": analysis.get("justification"),
                    "passed": rule_passed,
                    "detail": analysis.get("detail", ""),
                }
            )
        vex_gate = "FAIL" if vex_failed else "PASS"

    decision = "ACCEPT" if (ver_gate == "PASS" and blocked_gate == "PASS" and vex_gate == "PASS") else "REJECT"
    return {
        "decision": decision,
        "cra_witness_version": __version__,
        "policy_id": merged.get("policy_id", DEFAULT_ACCEPTANCE_POLICY["policy_id"]),
        "policy_name": merged.get("policy_name", DEFAULT_ACCEPTANCE_POLICY["policy_name"]),
        "binary_name": ver.get("binary_name", binary_path.name),
        "binary_format": ver.get("binary_format"),
        "on_disk_sha256": ver.get("on_disk_sha256"),
        "exec_coverage_pct": ver.get("exec_coverage_pct"),
        "verified_builder_tier": pillars.get("builder_trust", {}).get("verified_tier"),
        "gates": {
            "verification_5_pillar": ver_gate,
            "blocked_components_gate": blocked_gate,
            "vex_reachability_gate": vex_gate,
        },
        "blocked_matches": blocked_matches,
        "vex_results": vex_results,
        "blocking_reasons": blocking_reasons,
        "warnings": warnings,
        "verification": ver,
        "regulatory_boundary": (
            ver.get("regulatory_boundary")
            or "Technical release-evidence check only; does not constitute EU CRA conformity assessment or prove absence of runtime bugs."
        ),
    }


def render_acceptance_markdown(report: dict[str, Any]) -> str:
    """Renders a buyer-ready Markdown Firmware Release Acceptance Receipt."""
    gates = report.get("gates", {})
    lines = [
        f"# Firmware Release Acceptance Receipt — {report['decision']}",
        "",
        f"- **Policy**: `{report.get('policy_name')}` (`{report.get('policy_id')}`)",
        f"- **Binary**: `{report.get('binary_name')}` (`{report.get('binary_format') or 'unknown'}`)",
        f"- **On-Disk SHA-256**: `{report.get('on_disk_sha256') or 'n/a'}`",
        f"- **Executable Coverage**: `{report.get('exec_coverage_pct', 'n/a')}%`",
        f"- **Builder Trust Tier**: `{report.get('verified_builder_tier') or 'n/a'}`",
        "",
        "## Acceptance Gates",
        "",
        "| Gate | Status |",
        "| :--- | :---: |",
        f"| 5-Pillar Verification (`verify_bundle`) | **{gates.get('verification_5_pillar', 'SKIPPED')}** |",
        f"| Blocked Component Deny-List | **{gates.get('blocked_components_gate', 'SKIPPED')}** |",
        f"| VEX Reachability Rules | **{gates.get('vex_reachability_gate', 'SKIPPED')}** |",
    ]

    if report.get("vex_results"):
        lines.extend(["", "## CVE / VEX Reachability Outcomes", ""])
        for v in report["vex_results"]:
            just = f" (`{v['justification']}`)" if v.get("justification") else ""
            status_word = "PASS" if v["passed"] else "BLOCK"
            lines.append(
                f"- **{v['cve_id']}** on `{v['component']}` ({', '.join(v['affected_objects'])}): "
                f"`{v['state']}`{just} -> **{status_word}**"
            )

    if report.get("blocking_reasons"):
        lines.extend(["", "## Blocking Reasons", ""])
        for r in report["blocking_reasons"]:
            lines.append(f"- {r}")

    if report.get("warnings"):
        lines.extend(["", "## Warnings", ""])
        for w in report["warnings"]:
            lines.append(f"- {w}")

    lines.extend(["", f"> {report.get('regulatory_boundary', '')}", ""])
    return "\n".join(lines)
