"""Release contract, packaging metadata, MCP manifest, and self-contained Action regression tests."""

from __future__ import annotations

import email
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cra_witness import __version__  # noqa: E402
from tests.elf_build_harness import build_zephyr_arm_fixture  # noqa: E402


class TestReleaseContractsAndActionRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cra_witness_rel_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_single_source_version_and_zero_deps_parity(self) -> None:
        pyproj = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproj["project"]["version"], __version__)
        self.assertEqual(pyproj["project"]["dependencies"], [])
        self.assertEqual(pyproj["build-system"]["requires"], [])

        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import _build_backend  # noqa: E402

        self.assertEqual(_build_backend.VERSION, __version__)

        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server["version"], __version__)
        self.assertEqual(server["packages"][0]["version"], __version__)

        card = json.loads((ROOT / ".well-known" / "agent-card.json").read_text(encoding="utf-8"))
        self.assertEqual(card["version"], __version__)
        allowed_card_keys = {
            "name", "description", "version", "license", "author",
            "url", "mcpServer", "capabilities", "skills",
        }
        self.assertTrue(set(card.keys()).issubset(allowed_card_keys), set(card.keys()) - allowed_card_keys)

    def test_02_mcp_server_json_schema_and_tool_descriptions(self) -> None:
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        allowed_top = {
            "$schema", "_meta", "description", "icons", "name",
            "packages", "remotes", "repository", "title", "version", "websiteUrl",
        }
        self.assertTrue(set(server.keys()).issubset(allowed_top), set(server.keys()) - allowed_top)
        self.assertRegex(server["name"], r"^[a-zA-Z0-9.-]+/[a-zA-Z0-9._-]+$")
        self.assertGreaterEqual(len(server["description"]), 1)
        self.assertLessEqual(len(server["description"]), 100)
        self.assertLessEqual(len(server.get("title", "")), 100)

        pkg = server["packages"][0]
        self.assertEqual(pkg["registryType"], "pypi")
        self.assertEqual(pkg["identifier"], "cra-witness")
        self.assertEqual(pkg["transport"]["type"], "stdio")
        self.assertEqual(pkg["packageArguments"][0]["value"], "mcp")
        for forbidden_pkg_key in ("status", "command"):
            self.assertNotIn(forbidden_pkg_key, pkg)

        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"<!-- mcp-name: {server['name']} -->", readme)

        from cra_witness.mcp_server import TOOLS

        self.assertEqual(len(TOOLS), 5)
        for tool in TOOLS:
            for prop_name, prop_schema in tool["inputSchema"]["properties"].items():
                self.assertTrue(
                    bool(prop_schema.get("description")),
                    f"Missing description on MCP property {tool['name']}.{prop_name}",
                )

    def test_03_sdist_pkg_info_and_wheel_metadata_compliance(self) -> None:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        import _build_backend  # noqa: E402

        dist_dir = self.tmp / "dist"
        prev = Path.cwd()
        try:
            os.chdir(ROOT)
            whl_name = _build_backend.build_wheel(str(dist_dir))
            sdist_name = _build_backend.build_sdist(str(dist_dir))
        finally:
            os.chdir(prev)

        prefix = f"cra_witness-{__version__}"
        with tarfile.open(dist_dir / sdist_name, "r:gz") as tf:
            names = tf.getnames()
            self.assertIn(f"{prefix}/PKG-INFO", names)
            self.assertIn(f"{prefix}/src/cra_witness/_action_runner.py", names)
            pkg_raw = tf.extractfile(f"{prefix}/PKG-INFO").read().decode("utf-8")
        msg_sdist = email.message_from_string(pkg_raw)
        self.assertEqual(msg_sdist["Metadata-Version"], "2.1")
        self.assertEqual(msg_sdist["Name"], "cra-witness")
        self.assertEqual(msg_sdist["Version"], __version__)
        self.assertEqual(msg_sdist["Author"], "Alyx")
        self.assertIn("<!-- mcp-name: io.github.menomemo/cra-witness -->", msg_sdist.get_payload())

        with zipfile.ZipFile(dist_dir / whl_name, "r") as zf:
            meta_raw = zf.read(f"{prefix}.dist-info/METADATA").decode("utf-8")
        msg_whl = email.message_from_string(meta_raw)
        self.assertEqual(msg_whl["Version"], __version__)
        self.assertEqual(msg_whl.get_payload(), msg_sdist.get_payload())

    def test_04_action_yml_has_no_shell_interpolation_and_runs_self_contained(self) -> None:
        action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
        # Ensure ${{ ... }} expressions never appear after any 'run:' line
        in_run = False
        for lineno, line in enumerate(action_text.splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("run:"):
                in_run = True
                self.assertNotIn("${{", stripped, f"Line {lineno} interpolates template in run:")
            elif in_run and (re.match(r"^\s*-\s+", line) or re.match(r"^\s*(id|uses|with|env|if):", line)):
                in_run = False
            elif in_run:
                self.assertNotIn("${{ inputs.", line, f"Line {lineno} interpolates inputs inside bash run:")
                self.assertNotIn("${{ github.action_path", line, f"Line {lineno} interpolates action_path inside bash run:")

        # Simulate external consumer workflow with zero workspace PYTHONPATH & paths with spaces + injection metachars
        consumer_dir = self.tmp / "external consumer dir"
        consumer_dir.mkdir()
        fx = build_zephyr_arm_fixture(self.tmp / "fx_src")
        fw_bin = consumer_dir / "my meter fw.elf"
        fw_map = consumer_dir / "my meter fw.map"
        shutil.copy2(fx["binary_path"], fw_bin)
        shutil.copy2(fx["map_path"], fw_map)

        from cra_witness.crypto_dsse import generate_ecdsa_p256_keypair

        priv = consumer_dir / "odm priv.pem"
        pub = consumer_dir / "odm pub.pem"
        generate_ecdsa_p256_keypair(priv, pub)

        pwned_marker = self.tmp / "pwned_marker"
        injected_key_id = f"odm-$(touch {pwned_marker});id"
        bundle_out = consumer_dir / "out.dsse.json"
        gh_out = self.tmp / "gh_output.txt"
        gh_path = self.tmp / "gh_path.txt"
        runner_temp = self.tmp / "runner_temp"
        runner_temp.mkdir()

        runner_script = ROOT / "src" / "cra_witness" / "_action_runner.py"
        clean_base_env = {
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
            "ACTION_PATH": str(ROOT),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_PATH": str(gh_path),
        }

        # 1. mode=attest
        env_att = {
            **clean_base_env,
            "INPUT_MODE": "attest",
            "INPUT_BINARY": str(fw_bin),
            "INPUT_MAP": str(fw_map),
            "INPUT_PRIV_KEY": str(priv),
            "INPUT_PUB_KEY": str(pub),
            "INPUT_KEY_ID": injected_key_id,
            "INPUT_OUT": str(bundle_out),
        }
        r_att = subprocess.run([sys.executable, str(runner_script)], cwd="/tmp", env=env_att, capture_output=True, text=True, check=True)
        self.assertFalse(pwned_marker.exists(), "Shell injection executed unexpectedly!")
        self.assertIn(injected_key_id, bundle_out.read_text(encoding="utf-8"))
        att_json = json.loads(r_att.stdout)
        self.assertEqual(att_json["exec_coverage_pct"], 100.0)

        # 2. mode=verify
        env_ver = {
            **clean_base_env,
            "INPUT_MODE": "verify",
            "INPUT_BINARY": str(fw_bin),
            "INPUT_BUNDLE": str(bundle_out),
            "INPUT_PUB_KEY": str(pub),
        }
        r_ver = subprocess.run([sys.executable, str(runner_script)], cwd="/tmp", env=env_ver, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r_ver.stdout)["overall_verdict"], "PASS")

        # 3. mode=accept (PASS & FAIL)
        policy_ok = consumer_dir / "policy.json"
        policy_ok.write_text(json.dumps({"policy_id": "ext-gate", "min_coverage_pct": 95.0}), encoding="utf-8")
        receipt = consumer_dir / "RECEIPT.md"
        env_acc = {
            **clean_base_env,
            "INPUT_MODE": "accept",
            "INPUT_BINARY": str(fw_bin),
            "INPUT_BUNDLE": str(bundle_out),
            "INPUT_PUB_KEY": str(pub),
            "INPUT_POLICY": str(policy_ok),
            "INPUT_MARKDOWN_OUT": str(receipt),
        }
        r_acc = subprocess.run([sys.executable, str(runner_script)], cwd="/tmp", env=env_acc, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(r_acc.stdout)["decision"], "ACCEPT")
        self.assertIn("Firmware Release Acceptance Receipt — ACCEPT", receipt.read_text(encoding="utf-8"))

        # Check GITHUB_OUTPUT captured all expected keys cleanly
        gh_out_txt = gh_out.read_text(encoding="utf-8")
        self.assertIn("verdict<<", gh_out_txt)
        self.assertIn("decision<<", gh_out_txt)
        self.assertIn("receipt-path<<", gh_out_txt)

        # Verify `cra-witness mcp` (declared in server.json packageArguments) serves stdio JSON-RPC cleanly
        bin_dir = next((runner_temp).glob("cra-witness-action-*/bin"))
        mcp_proc = subprocess.run(
            [str(bin_dir / "cra-witness"), "mcp"],
            cwd="/tmp",
            input=(
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                + "\n"
                + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                + "\n"
            ),
            text=True,
            capture_output=True,
            check=True,
        )
        resps = [json.loads(ln) for ln in mcp_proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(resps[0]["result"]["serverInfo"]["version"], __version__)
        self.assertEqual(len(resps[1]["result"]["tools"]), 5)


if __name__ == "__main__":
    unittest.main()
