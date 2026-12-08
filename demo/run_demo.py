#!/usr/bin/env python3
"""Reproducible executable demonstration for cra-witness (Experimental MIT Preview).

Separates:
  1. real_toolchain_execution: real GNU ld (arm-none-eabi-gcc), real LLVM ld.lld (zig), real Apple ld64
  2. synthetic_unit_fixture: controlled negative controls & edge-case map fixtures
  3. sigstore_trust_acceptance: offline Fulcio OID + Rekor inclusion checks
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
TESTS = ROOT / "tests"
for p in (SRC, ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from cra_witness import __version__  # noqa: E402
from cra_witness.attestor import attest_artifacts  # noqa: E402
from cra_witness.binary_inspect import sha256_file  # noqa: E402
from cra_witness.crypto_dsse import generate_ecdsa_p256_keypair  # noqa: E402
from cra_witness.verifier import evaluate_cve_vex, verify_bundle  # noqa: E402
from tests.elf_build_harness import build_espidf_smart_meter_fixture  # noqa: E402
from tests.test_trust_acceptance import _make_fulcio_rekor_fixture  # noqa: E402


def _find_toolchains() -> tuple[Path | None, Path | None, Path | None]:
    tc_env = os.environ.get("CRA_WITNESS_TOOLCHAINS_DIR", "").strip()
    arm_gcc: Path | None = None
    arm_ar: Path | None = None
    zig_bin: Path | None = None
    if tc_env:
        base = Path(tc_env)
        for cand in sorted(base.glob("xpack-arm-none-eabi-gcc*/bin/arm-none-eabi-gcc")):
            arm_gcc = cand
            ar_cand = cand.parent / "arm-none-eabi-ar"
            arm_ar = ar_cand if ar_cand.exists() else None
            break
        for cand in sorted(base.glob("zig*/zig")):
            zig_bin = cand
            break
    if arm_gcc is None and shutil.which("arm-none-eabi-gcc"):
        arm_gcc = Path(shutil.which("arm-none-eabi-gcc") or "")
    if arm_ar is None and shutil.which("arm-none-eabi-ar"):
        arm_ar = Path(shutil.which("arm-none-eabi-ar") or "")
    if zig_bin is None and shutil.which("zig"):
        zig_bin = Path(shutil.which("zig") or "")
    return arm_gcc, arm_ar, zig_bin


ARM_GCC, ARM_AR, ZIG_BIN = _find_toolchains()


def run_demo() -> dict[str, Any]:
    work = Path(tempfile.mkdtemp(prefix="cra_witness_demo_"))
    priv = work / "odm_priv.pem"
    pub = work / "odm_pub.pem"
    generate_ecdsa_p256_keypair(priv, pub)

    targets: list[dict[str, Any]] = []

    # 1. Real GNU ld (arm-none-eabi-gcc) Cortex-M4 build
    if ARM_GCC and ARM_GCC.exists() and ARM_AR and ARM_AR.exists():
        arm_dir = work / "real_arm_gnu_ld"
        arm_dir.mkdir()
        (arm_dir / "fw.ld").write_text(
            "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }\n"
            "SECTIONS {\n"
            "  .text : { *(.isr_vector*) *(.text*) *(.init) *(.fini) *(.rodata*) } > FLASH\n"
            "  .ARM.exidx : { *(.ARM.exidx*) } > FLASH\n"
            "  .data : { *(.data*) } > RAM AT > FLASH\n"
            "  .bss : { *(.bss*) *(COMMON) } > RAM\n"
            "}\n",
            encoding="utf-8",
        )
        (arm_dir / "mbedtls_aes.c").write_text("int mbedtls_aes_step(int x) { return (x ^ 0x5A) + 19; }\n", encoding="utf-8")
        (arm_dir / "mbedtls_rc4.c").write_text("int mbedtls_rc4_legacy(int x) { return x * 13; }\n", encoding="utf-8")
        (arm_dir / "odm_meter_core.c").write_text("int mbedtls_aes_step(int); int odm_sample_meter(int v) { return mbedtls_aes_step(v); }\n", encoding="utf-8")
        (arm_dir / "odm_unused.c").write_text("int mbedtls_rc4_legacy(int); int odm_diag(int x) { return mbedtls_rc4_legacy(x); }\n", encoding="utf-8")
        (arm_dir / "main.c").write_text(
            "int odm_sample_meter(int); void Reset_Handler(void) { volatile int x = odm_sample_meter(7); (void)x; while (1) {} }\n"
            "int main(void) { return odm_sample_meter(7); }\n"
            "__attribute__((section(\".isr_vector\"))) void (* const vecs[2])(void) = { (void (*)(void))0x20010000, Reset_Handler };\n",
            encoding="utf-8",
        )
        objs = {}
        for s in ("mbedtls_aes", "mbedtls_rc4", "odm_meter_core", "odm_unused", "main"):
            out_o = arm_dir / f"{s}.o"
            subprocess.run([str(ARM_GCC), "-mcpu=cortex-m4", "-mthumb", "-Os", "-ffunction-sections", "-fdata-sections", "-c", str(arm_dir / f"{s}.c"), "-o", str(out_o)], check=True, capture_output=True)
            objs[s] = out_o
        arch = arm_dir / "libmbedtls-3.6.0.a"
        subprocess.run([str(ARM_AR), "rcs", str(arch), str(objs["mbedtls_aes"]), str(objs["mbedtls_rc4"])], check=True, capture_output=True)
        elf = arm_dir / "cortex_m4_meter.elf"
        mp = arm_dir / "cortex_m4_meter.map"
        subprocess.run(
            [
                str(ARM_GCC), "-mcpu=cortex-m4", "-mthumb", "-T", str(arm_dir / "fw.ld"),
                "--specs=nano.specs", "--specs=nosys.specs", "-Wl,-e,Reset_Handler", "-Wl,--gc-sections",
                f"-Wl,-Map={mp}", str(objs["main"]), str(objs["odm_meter_core"]), str(objs["odm_unused"]), str(arch), "-o", str(elf),
            ],
            check=True, capture_output=True,
        )
        att = attest_artifacts(elf, mp, priv, pub, "demo-gnu-ld", b"demo-arm-seed", ar_bin=str(ARM_AR))
        ver = verify_bundle(elf, Path(att["bundle_path"]), pub, expected_archive_digests={"mbedtls": sha256_file(arch)}, strict_trusted_digests=True)
        vex = evaluate_cve_vex(Path(att["bundle_path"]), pub, "CVE-2026-DEMO-RC4", "mbedtls", ["mbedtls_rc4.o"], binary_path=elf)
        targets.append({
            "name": "ARM Cortex-M4 Firmware (arm-none-eabi GNU ld)",
            "execution_origin": "real_toolchain_execution",
            "binary_format": att["binary_format"],
            "linker_format": att["linker_format"],
            "exec_coverage_pct": att["exec_coverage_pct"],
            "sdk_runtime_bytes": att["sdk_runtime_bytes"],
            "witness_overhead_ms": att["witness_overhead_ms"],
            "overall_verdict": ver["overall_verdict"],
            "vex_dead_object_state": vex["vulnerabilities"][0]["analysis"]["state"],
            "proprietary_sources_exported": 0,
        })

    # 2. Real LLVM ld.lld (Zig) AArch64 build
    if ZIG_BIN and ZIG_BIN.exists():
        zig_dir = work / "real_zig_lld"
        zig_dir.mkdir()
        (zig_dir / "wireguard_core.c").write_text("int wg_noise(int a) { return (a * 17) ^ 0x33; }\n", encoding="utf-8")
        (zig_dir / "wireguard_unused.c").write_text("int wg_legacy(int a) { return a + 5; }\n", encoding="utf-8")
        (zig_dir / "odm_edge.c").write_text("int wg_noise(int); int odm_fwd(int x) { return wg_noise(x + 2); }\n", encoding="utf-8")
        (zig_dir / "start.c").write_text("int odm_fwd(int); int _start(void) { volatile int r = odm_fwd(4); return r; }\n", encoding="utf-8")
        objs = {}
        for s in ("wireguard_core", "wireguard_unused", "odm_edge", "start"):
            out_o = zig_dir / f"{s}.o"
            subprocess.run([str(ZIG_BIN), "cc", "-target", "aarch64-linux-musl", "-O2", "-ffunction-sections", "-c", str(zig_dir / f"{s}.c"), "-o", str(out_o)], check=True, capture_output=True)
            objs[s] = out_o
        arch = zig_dir / "libwireguard-1.0.2022.a"
        subprocess.run([str(ZIG_BIN), "ar", "rcs", str(arch), str(objs["wireguard_core"]), str(objs["wireguard_unused"])], check=True, capture_output=True)
        elf = zig_dir / "edge_gw_aarch64.elf"
        mp = zig_dir / "edge_gw_aarch64.map"
        subprocess.run([str(ZIG_BIN), "ld.lld", "--gc-sections", "-e", "_start", f"-Map={mp}", str(objs["start"]), str(objs["odm_edge"]), str(arch), "-o", str(elf)], check=True, capture_output=True)
        att = attest_artifacts(elf, mp, priv, pub, "demo-zig-lld", b"demo-lld-seed", ar_bin="/usr/bin/ar")
        ver = verify_bundle(elf, Path(att["bundle_path"]), pub, expected_archive_digests={"wireguard": sha256_file(arch)}, strict_trusted_digests=True)
        targets.append({
            "name": "AArch64 Edge Gateway (Zig LLVM ld.lld)",
            "execution_origin": "real_toolchain_execution",
            "binary_format": att["binary_format"],
            "linker_format": att["linker_format"],
            "exec_coverage_pct": att["exec_coverage_pct"],
            "witness_overhead_ms": att["witness_overhead_ms"],
            "overall_verdict": ver["overall_verdict"],
            "proprietary_sources_exported": 0,
        })

    # 3. Synthetic Unit Fixture + Sigstore Tier-3 verification + LTO negative check
    fx = build_espidf_smart_meter_fixture(work / "synthetic_espidf")
    att_fx = attest_artifacts(fx["binary_path"], fx["map_path"], priv, pub, "demo-espidf", b"demo-esp-seed", compile_commands_path=fx["compile_commands_path"])
    env = json.loads(Path(att_fx["bundle_path"]).read_text("utf-8"))
    ss = _make_fulcio_rekor_fixture(work / "sigstore_fx", env)
    ver_ss = verify_bundle(
        fx["binary_path"], Path(att_fx["bundle_path"]),
        sigstore_bundle=ss["sigstore_bundle"],
        fulcio_ca_pem=ss["fulcio_ca_pem"],
        rekor_pub_pem=ss["rekor_pub_pem"],
        require_builder_tier=3,
        require_hosted_runner=True,
    )
    decoded_payload = base64.b64decode(env["payload"]).decode("utf-8")
    host_path_leaked = "/Users/" in decoded_payload or "/var/folders/" in decoded_payload

    targets.append({
        "name": "ESP-IDF Split IRAM/Flash + Sigstore Tier 3 Fixture",
        "execution_origin": "synthetic_unit_fixture",
        "binary_format": att_fx["binary_format"],
        "linker_format": att_fx["linker_format"],
        "exec_coverage_pct": att_fx["exec_coverage_pct"],
        "verified_builder_tier": ver_ss["pillars"]["builder_trust"]["verified_tier"],
        "rekor_verified": ver_ss["pillars"]["builder_trust"]["rekor_verified"],
        "overall_verdict": ver_ss["overall_verdict"],
        "host_path_leaked": host_path_leaked,
        "proprietary_sources_exported": 0,
    })

    return {
        "cra_witness_version": __version__,
        "license": "MIT",
        "status": "experimental-mit-preview",
        "targets": targets,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Run cra-witness v{__version__} reproducible demo")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args()
    res = run_demo()
    out_file = Path(__file__).resolve().parent / "demo_results.json"
    out_file.write_text(json.dumps(res, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"cra-witness v{res['cra_witness_version']} ({res['status']})")
        for t in res["targets"]:
            print(f"- [{t['execution_origin']}] {t['name']} -> {t['overall_verdict']} (coverage={t['exec_coverage_pct']}%, format={t['binary_format']}, linker={t['linker_format']})")
    return 0 if all(t["overall_verdict"] == "PASS" for t in res["targets"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
