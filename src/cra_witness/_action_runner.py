#!/usr/bin/env python3
"""Self-contained, shell-injection-safe GitHub Action runner for cra-witness."""

from __future__ import annotations

import importlib.util
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any

EXPECTED_VERSION = "0.3.2"


def _env_in(name: str, default: str = "") -> str:
    underscore_key = f"INPUT_{name.upper().replace('-', '_')}"
    hyphen_key = f"INPUT_{name.upper()}"
    val = os.environ.get(underscore_key)
    if val is None:
        val = os.environ.get(hyphen_key, default)
    return val.strip()


def _is_truthy(val: str) -> bool:
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _install_isolated_wheel(action_path: Path) -> Path:
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    base_root = Path(runner_temp) if runner_temp else Path(tempfile.gettempdir())
    install_root = base_root / f"cra-witness-action-{EXPECTED_VERSION}-{os.getpid()}"
    dist_dir = install_root / "dist"
    site_dir = install_root / "site-packages"
    bin_dir = install_root / "bin"
    for d in (dist_dir, site_dir, bin_dir):
        d.mkdir(parents=True, exist_ok=True)

    backend_file = action_path / "_build_backend.py"
    if not backend_file.exists():
        raise RuntimeError(f"Missing PEP 517 backend at {backend_file}")

    spec = importlib.util.spec_from_file_location("_cra_witness_build_backend", backend_file)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load build backend from {backend_file}")
    backend = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(backend)

    prev_cwd = Path.cwd()
    try:
        os.chdir(action_path)
        whl_name = backend.build_wheel(str(dist_dir))
    finally:
        os.chdir(prev_cwd)

    whl_path = dist_dir / whl_name
    with zipfile.ZipFile(whl_path, "r") as zf:
        zf.extractall(site_dir)

    ver_file = site_dir / "cra_witness" / "_version.py"
    ver_ns: dict[str, Any] = {}
    exec(ver_file.read_text(encoding="utf-8"), ver_ns)
    if ver_ns.get("__version__") != EXPECTED_VERSION:
        raise RuntimeError(
            f"Version mismatch in built wheel: expected {EXPECTED_VERSION!r}, got {ver_ns.get('__version__')!r}"
        )

    py_exe = sys.executable
    for script_name, mod_fn in (
        ("cra-witness", ("cra_witness.cli", "cli_main")),
        ("cra-witness-mcp", ("cra_witness.mcp_server", "main")),
    ):
        mod, fn = mod_fn
        shim = bin_dir / script_name
        shim.write_text(
            f"#!{py_exe}\n"
            "import sys\n"
            f"sys.path.insert(0, {str(site_dir)!r})\n"
            f"from {mod} import {fn}\n"
            f"sys.exit({fn}())\n",
            encoding="utf-8",
        )
        shim.chmod(0o755)

    gh_path = os.environ.get("GITHUB_PATH", "").strip()
    if gh_path:
        with open(gh_path, "a", encoding="utf-8") as fh:
            fh.write(f"{bin_dir}\n")

    return bin_dir / "cra-witness"


def _write_github_output(outputs: dict[str, str]) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not gh_out:
        return
    delim = f"CRAWITNESS_{secrets.token_hex(8)}"
    with open(gh_out, "a", encoding="utf-8") as fh:
        for k, v in outputs.items():
            if not v:
                continue
            fh.write(f"{k}<<{delim}\n{v}\n{delim}\n")


def _build_cli_argv(cli_bin: Path, mode: str) -> tuple[list[str], str]:
    binary = _env_in("binary")
    if not binary:
        raise ValueError("Input 'binary' is required.")

    argv = [str(cli_bin)]
    receipt_out = ""

    if mode == "attest":
        map_path = _env_in("map")
        priv_key = _env_in("priv-key")
        if not map_path or not priv_key:
            raise ValueError("mode='attest' requires both 'map' and 'priv-key' inputs.")
        argv.extend([
            "attest",
            "--bin", binary,
            "--map", map_path,
            "--priv-key", priv_key,
            "--key-id", _env_in("key-id", "odm-ci-p256-01") or "odm-ci-p256-01",
        ])
        for opt, flag in (
            ("pub-key", "--pub-key"),
            ("out", "--out"),
            ("compile-commands", "--compile-commands"),
        ):
            val = _env_in(opt)
            if val:
                argv.extend([flag, val])

    elif mode == "verify":
        bundle = _env_in("bundle")
        if not bundle:
            raise ValueError("mode='verify' requires 'bundle' input.")
        argv.extend(["verify", "--bin", binary, "--bundle", bundle])
        for opt, flag in (
            ("pub-key", "--pub-key"),
            ("trusted-digests", "--trusted-digests"),
            ("sigstore-bundle", "--sigstore-bundle"),
            ("fulcio-ca", "--fulcio-ca"),
            ("rekor-pub", "--rekor-pub"),
            ("trusted-builders", "--trusted-builders"),
            ("require-builder-tier", "--require-builder-tier"),
            ("min-coverage", "--min-coverage"),
            ("max-lto-pct", "--max-lto-pct"),
        ):
            val = _env_in(opt)
            if val:
                argv.extend([flag, val])
        if _is_truthy(_env_in("strict-trusted-digests")):
            argv.append("--strict-trusted-digests")
        if _is_truthy(_env_in("require-hosted-runner")):
            argv.append("--require-hosted-runner")

    elif mode == "accept":
        bundle = _env_in("bundle")
        policy = _env_in("policy")
        if not bundle or not policy:
            raise ValueError("mode='accept' requires both 'bundle' and 'policy' inputs.")
        argv.extend(["accept", "--bin", binary, "--bundle", bundle, "--policy", policy])
        for opt, flag in (
            ("pub-key", "--pub-key"),
            ("sigstore-bundle", "--sigstore-bundle"),
            ("fulcio-ca", "--fulcio-ca"),
            ("rekor-pub", "--rekor-pub"),
        ):
            val = _env_in(opt)
            if val:
                argv.extend([flag, val])
        receipt_out = _env_in("markdown-out")
        if receipt_out:
            argv.extend(["--markdown-out", receipt_out])
    else:
        raise ValueError(f"Unsupported mode {mode!r}; expected 'attest', 'verify', or 'accept'.")

    return argv, receipt_out


def main() -> int:
    action_path_str = os.environ.get("ACTION_PATH", "").strip() or str(Path(__file__).resolve().parents[2])
    action_path = Path(action_path_str)
    mode = _env_in("mode", "attest") or "attest"

    cli_bin = _install_isolated_wheel(action_path)
    try:
        argv, receipt_out = _build_cli_argv(cli_bin, mode)
    except ValueError as exc:
        print(f"cra-witness action input error: {exc}", file=sys.stderr)
        return 2

    child_env = dict(os.environ)
    child_env.pop("PYTHONPATH", None)
    proc = subprocess.run(argv, capture_output=True, text=True, env=child_env, check=False)

    if proc.stdout:
        sys.stdout.write(proc.stdout)
        sys.stdout.flush()
    if proc.stderr:
        sys.stderr.write(proc.stderr)
        sys.stderr.flush()

    outputs: dict[str, str] = {}
    try:
        parsed = json.loads(proc.stdout)
        if mode == "attest":
            outputs["bundle-path"] = str(parsed.get("bundle_path", ""))
        elif mode == "verify":
            outputs["bundle-path"] = _env_in("bundle")
            outputs["verdict"] = str(parsed.get("overall_verdict", ""))
        elif mode == "accept":
            outputs["bundle-path"] = _env_in("bundle")
            outputs["decision"] = str(parsed.get("decision", ""))
            outputs["verdict"] = str(parsed.get("verification", {}).get("overall_verdict", ""))
            if receipt_out and Path(receipt_out).exists():
                outputs["receipt-path"] = receipt_out
    except Exception:
        pass

    _write_github_output(outputs)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
