"""Unit & synthetic-fixture test suite for cra-witness v0.3.1 (execution_origin = 'synthetic_unit_fixture')."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cra_witness.acceptance import evaluate_release_policy, render_acceptance_markdown  # noqa: E402
from cra_witness.attestor import attest_artifacts  # noqa: E402
from cra_witness.binary_inspect import inspect_binary_executable_bytes  # noqa: E402
from cra_witness.cli import cli_main  # noqa: E402
from cra_witness.crypto_dsse import generate_ecdsa_p256_keypair  # noqa: E402
from cra_witness.map_parsers import parse_gnu_ld_map, parse_llvm_lld_map  # noqa: E402
from cra_witness.verifier import evaluate_cve_vex, verify_bundle  # noqa: E402
from tests.elf_build_harness import (  # noqa: E402
    build_espidf_smart_meter_fixture,
    build_lld_aarch64_fixture,
    build_zephyr_arm_fixture,
)


class TestCraWitnessUnitFixtures(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cra_witness_unit_"))
        self.priv = self.tmp / "odm_priv.pem"
        self.pub = self.tmp / "odm_pub.pem"
        self.spki_fp = generate_ecdsa_p256_keypair(self.priv, self.pub)

    def test_01_zephyr_arm_elf32_gnu_ld_fixture(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "zephyr")
        self.assertEqual(fx["execution_origin"], "synthetic_unit_fixture")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="zephyr-ci-01",
            redact_secret=b"test-seed-zephyr",
        )
        self.assertEqual(att["binary_format"], "ELF32-ARM")
        self.assertEqual(att["linker_format"], "gnu_ld")
        self.assertEqual(att["exec_coverage_pct"], 100.0)

        ver = verify_bundle(fx["binary_path"], Path(att["bundle_path"]), self.pub)
        self.assertEqual(ver["overall_verdict"], "PASS", ver)
        self.assertEqual(ver["pillars"]["artifact_identity"]["status"], "PASS")
        self.assertEqual(ver["pillars"]["evidence_completeness"]["status"], "PASS")
        self.assertEqual(ver["pillars"]["builder_trust"]["verified_tier"], "TIER_1_SELF_ASSERTED_KEY")

    def test_02_espidf_wrapped_iram_flash_and_ci_env_not_overtrusted(self) -> None:
        fx = build_espidf_smart_meter_fixture(self.tmp / "espidf")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="gh-actions-sim-01",
            redact_secret=b"test-seed-esp",
            compile_commands_path=fx["compile_commands_path"],
            ci_env={
                "GITHUB_ACTIONS": "true",
                "GITHUB_REPOSITORY": "acme-odm/smart-meter-fw",
                "GITHUB_WORKFLOW_REF": "acme-odm/smart-meter-fw/.github/workflows/release.yml@refs/tags/v1.4",
                "GITHUB_SHA": "deadbeef12345678",
            },
        )
        # Environment variables alone MUST remain TIER_1_SELF_ASSERTED_KEY
        self.assertEqual(att["builder_trust_tier"], "TIER_1_SELF_ASSERTED_KEY")
        self.assertEqual(att["exec_coverage_pct"], 100.0)

        ver_tier2 = verify_bundle(
            fx["binary_path"],
            Path(att["bundle_path"]),
            self.pub,
            require_builder_tier=2,
        )
        self.assertEqual(ver_tier2["overall_verdict"], "FAIL")
        self.assertEqual(ver_tier2["pillars"]["builder_trust"]["status"], "FAIL")

    def test_03_llvm_lld_aarch64_fixture(self) -> None:
        fx = build_lld_aarch64_fixture(self.tmp / "lld_gw")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="lld-ci-01",
            redact_secret=b"test-seed-lld",
        )
        self.assertEqual(att["binary_format"], "ELF64-AArch64")
        self.assertEqual(att["linker_format"], "llvm_lld")
        self.assertEqual(att["exec_coverage_pct"], 100.0)
        ver = verify_bundle(fx["binary_path"], Path(att["bundle_path"]), self.pub)
        self.assertEqual(ver["overall_verdict"], "PASS", ver)

    def test_04_dead_stripped_zero_byte_objects_excluded(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "deadstrip")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="ci-deadstrip",
            redact_secret=b"seed-dead",
        )
        mbed_comp = next(c for c in att["components"] if "mbedtls" in c["name"])
        self.assertEqual(mbed_comp["archive_total_objects"], 4)
        self.assertEqual(mbed_comp["live_linked_objects_count"], 2)
        self.assertEqual(mbed_comp["dead_stripped_objects_count"], 1)

    def test_05_cli_verify_with_trusted_digests_and_poison_catch(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "td_test")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="td-key",
            redact_secret=b"td-seed",
        )
        mbed_comp = next(c for c in att["components"] if "mbedtls" in c["name"])
        td_good = self.tmp / "trusted_good.json"
        td_good.write_text(json.dumps({mbed_comp["purl"]: mbed_comp["archive_sha256"]}), encoding="utf-8")

        rc_good = cli_main([
            "verify",
            "--bin", str(fx["binary_path"]),
            "--bundle", att["bundle_path"],
            "--pub-key", str(self.pub),
            "--trusted-digests", str(td_good),
        ])
        self.assertEqual(rc_good, 0)

        td_bad = self.tmp / "trusted_bad.json"
        td_bad.write_text(json.dumps({mbed_comp["purl"]: "0" * 64}), encoding="utf-8")
        rc_bad = cli_main([
            "verify",
            "--bin", str(fx["binary_path"]),
            "--bundle", att["bundle_path"],
            "--pub-key", str(self.pub),
            "--trusted-digests", str(td_bad),
        ])
        self.assertEqual(rc_bad, 1)

    def test_06_on_disk_binary_header_blocks_swapped_binary(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "forge_sz")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="forge-test",
            redact_secret=b"forge-seed",
        )
        fx2 = build_espidf_smart_meter_fixture(self.tmp / "forge_bigger")
        ver = verify_bundle(fx2["binary_path"], Path(att["bundle_path"]), self.pub)
        self.assertEqual(ver["overall_verdict"], "FAIL")
        self.assertEqual(ver["pillars"]["artifact_identity"]["status"], "FAIL")

    def test_07_on_disk_exec_inspector_fallback_for_stripped_elf_sections(self) -> None:
        fx = build_lld_aarch64_fixture(self.tmp / "stripped_elf")
        raw = bytearray(fx["binary_path"].read_bytes())
        raw[40:48] = b"\x00" * 8
        raw[60:62] = b"\x00\x00"
        stripped_path = self.tmp / "stripped_aarch64.elf"
        stripped_path.write_bytes(bytes(raw))
        info = inspect_binary_executable_bytes(stripped_path)
        self.assertEqual(info["measurement_source"], "elf_program_headers_pt_load_exec")
        self.assertGreater(info["exec_bytes"], 0)

    def test_08_rfc6962_selective_disclosure_and_tamper_rejection(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "merkle_test")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="merkle-ci",
            redact_secret=b"merkle-secret",
        )
        vault = json.loads(Path(att["private_openings_path"]).read_text("utf-8"))
        self.assertEqual(len(vault["openings_by_unit_id"]), 2)
        first_uid = sorted(vault["openings_by_unit_id"].keys())[0]
        opening = vault["openings_by_unit_id"][first_uid]

        ver_ok = verify_bundle(fx["binary_path"], Path(att["bundle_path"]), self.pub, selective_opening=opening)
        self.assertEqual(ver_ok["overall_verdict"], "PASS", ver_ok)
        self.assertEqual(ver_ok["pillars"]["selective_disclosure"]["status"], "PASS")

        bad_opening = dict(opening)
        bad_opening["unit_label"] = "evil_backdoor.o"
        ver_bad = verify_bundle(fx["binary_path"], Path(att["bundle_path"]), self.pub, selective_opening=bad_opening)
        self.assertEqual(ver_bad["overall_verdict"], "FAIL")
        self.assertEqual(ver_bad["pillars"]["selective_disclosure"]["status"], "FAIL")

    def test_09_source_confidentiality_and_zero_host_path_leakage(self) -> None:
        fx = build_espidf_smart_meter_fixture(self.tmp / "secret_check")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="conf-ci",
            redact_secret=b"conf-secret",
        )
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        decoded = base64.b64decode(env["payload"]).decode("utf-8")
        for forbidden in ("meter_isr", "meter_dlms_core", "sample_ct_sensor_isr", "dlms_parse_frame", "/Users/", "/var/folders/", "/tmp/"):
            self.assertNotIn(forbidden, decoded)

    def test_10_deterministic_statement_across_repeated_attestations(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "det_check")
        (self.tmp / "run1").mkdir()
        (self.tmp / "run2").mkdir()
        b1 = self.tmp / "run1" / "zephyr.cra-witness.dsse.json"
        b2 = self.tmp / "run2" / "zephyr.cra-witness.dsse.json"
        attest_artifacts(
            binary_path=fx["binary_path"], map_path=fx["map_path"], priv_pem=self.priv, pub_pem=self.pub,
            key_id="det-ci", redact_secret=b"same-seed", out_bundle_path=b1,
        )
        attest_artifacts(
            binary_path=fx["binary_path"], map_path=fx["map_path"], priv_pem=self.priv, pub_pem=self.pub,
            key_id="det-ci", redact_secret=b"same-seed", out_bundle_path=b2,
        )
        p1 = json.loads(b1.read_text("utf-8"))["payload"]
        p2 = json.loads(b2.read_text("utf-8"))["payload"]
        self.assertEqual(p1, p2)

    def test_11_cve_vex_triage_dead_stripped_vs_live_linked(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "vex_test")
        att = attest_artifacts(
            binary_path=fx["binary_path"], map_path=fx["map_path"], priv_pem=self.priv, pub_pem=self.pub,
            key_id="vex-ci", redact_secret=b"vex-seed",
        )
        vex_dead = evaluate_cve_vex(
            Path(att["bundle_path"]), self.pub,
            cve_id="CVE-2025-99901", component_query="mbedtls",
            affected_objects=["pkcs12_legacy.c.o"], binary_path=fx["binary_path"],
        )
        self.assertEqual(vex_dead["vulnerabilities"][0]["analysis"]["state"], "not_affected")
        self.assertEqual(vex_dead["vulnerabilities"][0]["analysis"]["justification"], "code_not_reachable")

        vex_live = evaluate_cve_vex(
            Path(att["bundle_path"]), self.pub,
            cve_id="CVE-2025-99902", component_query="mbedtls",
            affected_objects=["aes_gcm.c.o"], binary_path=fx["binary_path"],
        )
        self.assertEqual(vex_live["vulnerabilities"][0]["analysis"]["state"], "in_triage")

    def test_12_mcp_stdio_server_end_to_end(self) -> None:
        fx = build_espidf_smart_meter_fixture(self.tmp / "mcp_test")
        att = attest_artifacts(
            binary_path=fx["binary_path"], map_path=fx["map_path"], priv_pem=self.priv, pub_pem=self.pub,
            key_id="mcp-ci", redact_secret=b"mcp-seed",
        )
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "verify_bundle",
                    "arguments": {
                        "binary_path": str(fx["binary_path"]),
                        "bundle_path": att["bundle_path"],
                        "pub_key_path": str(self.pub),
                    },
                },
            },
            {
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "evaluate_cve_vex",
                    "arguments": {
                        "bundle_path": att["bundle_path"],
                        "pub_key_path": str(self.pub),
                        "cve_id": "CVE-2025-88811",
                        "component_query": "mbedtls",
                        "affected_objects": ["md5_weak.c.obj"],
                    },
                },
            },
        ]
        stdin_blob = "\n".join(json.dumps(r) for r in reqs) + "\n"
        env = {"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/opt/homebrew/bin:/bin"}
        proc = subprocess.run(
            [sys.executable, "-m", "cra_witness.mcp_server"],
            input=stdin_blob, text=True, capture_output=True, env=env, check=True,
        )
        resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(resps), 4)
        verify_payload = json.loads(resps[2]["result"]["content"][0]["text"])
        self.assertEqual(verify_payload["overall_verdict"], "PASS")
        vex_payload = json.loads(resps[3]["result"]["content"][0]["text"])
        self.assertEqual(vex_payload["vulnerabilities"][0]["analysis"]["state"], "not_affected")

    def test_13_gnu_ld_and_lld_parser_edge_cases(self) -> None:
        gnu = parse_gnu_ld_map(
            "Linker script and memory map\n"
            ".text 0x08000000 0x30\n"
            " .text.very_long_fn\n"
            "                0x08000000       0x20 main.o\n"
            " *fill*         0x08000020       0x10 00\n"
        )
        self.assertEqual(gnu["object_exec_bytes"]["main.o"], 32)
        self.assertEqual(gnu["alignment_fill_bytes"], 16)

        lld = parse_llvm_lld_map(
            "             VMA              LMA     Size Align Out     In      Symbol\n"
            "          400000           400000       40    16 .text\n"
            "          400000           400000       30     4         app.o:(.text.main)\n"
            "          400000           400000       18     1                 main\n"
        )
        self.assertEqual(lld["object_exec_bytes"]["app.o"], 48)
        self.assertEqual(lld["alignment_fill_bytes"], 16)

    def test_14_acceptance_as_code_policy_accept_and_reject(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "accept_test")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="accept-ci",
            redact_secret=b"accept-seed",
        )
        mbed_comp = next(c for c in att["components"] if "mbedtls" in c["name"])
        accept_policy = {
            "policy_id": "eu-gate-v1",
            "policy_name": "EU Meter Release Policy",
            "min_coverage_pct": 95.0,
            "max_lto_opaque_pct": 5.0,
            "strict_trusted_digests": True,
            "trusted_digests": {
                mbed_comp["purl"]: mbed_comp["archive_sha256"],
                "lwip": next(c for c in att["components"] if "lwip" in c["name"])["archive_sha256"],
            },
            "blocked_components": ["telnetd"],
            "vex_rules": [
                {
                    "cve_id": "CVE-2025-99901",
                    "component": "mbedtls",
                    "affected_objects": ["pkcs12_legacy.c.o"],
                }
            ],
        }
        policy_path = self.tmp / "policy.json"
        policy_path.write_text(json.dumps(accept_policy), encoding="utf-8")
        md_out = self.tmp / "RECEIPT.md"

        rc_ok = cli_main([
            "accept",
            "--bin", str(fx["binary_path"]),
            "--bundle", att["bundle_path"],
            "--pub-key", str(self.pub),
            "--policy", str(policy_path),
            "--markdown-out", str(md_out),
        ])
        self.assertEqual(rc_ok, 0)
        md_text = md_out.read_text(encoding="utf-8")
        self.assertIn("Firmware Release Acceptance Receipt — ACCEPT", md_text)
        self.assertIn("CVE-2025-99901", md_text)

        # Fail when a VEX rule hits a LIVE linked object (`aes_gcm.c.o` -> in_triage)
        reject_vex_policy = dict(accept_policy)
        reject_vex_policy["vex_rules"] = [
            {
                "cve_id": "CVE-2026-LIVE-AES",
                "component": "mbedtls",
                "affected_objects": ["aes_gcm.c.o"],
            }
        ]
        rep_live = evaluate_release_policy(fx["binary_path"], Path(att["bundle_path"]), reject_vex_policy, pub_pem=self.pub)
        self.assertEqual(rep_live["decision"], "REJECT")
        self.assertEqual(rep_live["gates"]["vex_reachability_gate"], "FAIL")

        # Fail when a blocked component name is matched or builder tier requirement isn't met
        reject_blocked_policy = dict(accept_policy)
        reject_blocked_policy["blocked_components"] = ["lwip"]
        rep_blocked = evaluate_release_policy(fx["binary_path"], Path(att["bundle_path"]), reject_blocked_policy, pub_pem=self.pub)
        self.assertEqual(rep_blocked["decision"], "REJECT")
        self.assertEqual(rep_blocked["gates"]["blocked_components_gate"], "FAIL")

        reject_tier_policy = dict(accept_policy)
        reject_tier_policy["require_builder_tier"] = 3
        rep_tier = evaluate_release_policy(fx["binary_path"], Path(att["bundle_path"]), reject_tier_policy, pub_pem=self.pub)
        self.assertEqual(rep_tier["decision"], "REJECT")
        self.assertEqual(rep_tier["gates"]["verification_5_pillar"], "FAIL")
        self.assertIn("BLOCK", render_acceptance_markdown(rep_live))

    def test_15_cli_demo_and_mcp_evaluate_release_policy(self) -> None:
        self.assertEqual(cli_main(["demo", "--json"]), 0)

        fx = build_zephyr_arm_fixture(self.tmp / "mcp_accept")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="mcp-accept-ci",
            redact_secret=b"mcp-accept-seed",
        )
        policy_path = self.tmp / "mcp_policy.json"
        policy_path.write_text(
            json.dumps({
                "policy_id": "mcp-gate",
                "min_coverage_pct": 95.0,
                "vex_rules": [
                    {"cve_id": "CVE-2025-99901", "component": "mbedtls", "affected_objects": ["pkcs12_legacy.c.o"]}
                ],
            }),
            encoding="utf-8",
        )
        req = {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "evaluate_release_policy",
                "arguments": {
                    "binary_path": str(fx["binary_path"]),
                    "bundle_path": att["bundle_path"],
                    "policy_path": str(policy_path),
                    "pub_key_path": str(self.pub),
                },
            },
        }
        proc = subprocess.run(
            [sys.executable, "-m", "cra_witness.mcp_server"],
            input=json.dumps(req) + "\n",
            text=True,
            capture_output=True,
            env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/opt/homebrew/bin:/bin"},
            check=True,
        )
        resp = json.loads(proc.stdout.splitlines()[0])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(payload["decision"], "ACCEPT")


if __name__ == "__main__":
    unittest.main()
