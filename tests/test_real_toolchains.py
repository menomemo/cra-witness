"""Real external toolchain & reproducible packaging tests (execution_origin = 'real_toolchain_execution').

Invokes real GNU ld (`arm-none-eabi-gcc`/`arm-none-eabi-ar`), real LLVM `ld.lld` (`zig cc`/`zig ar`/`zig ld.lld`),
real Apple `clang`/`ld64`, and builds/installs the PEP 517 wheel via `_build_backend.py`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cra_witness.attestor import attest_artifacts, wrap_link_command  # noqa: E402
from cra_witness.binary_inspect import sha256_file  # noqa: E402
from cra_witness.crypto_dsse import generate_ecdsa_p256_keypair  # noqa: E402
from cra_witness.verifier import evaluate_cve_vex, verify_bundle  # noqa: E402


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


class TestRealToolchainsAndPackaging(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cra_witness_real_"))
        self.priv = self.tmp / "odm_priv.pem"
        self.pub = self.tmp / "odm_pub.pem"
        generate_ecdsa_p256_keypair(self.priv, self.pub)

    def test_01_real_gnu_ld_arm_cortex_m4_with_dead_stripping(self) -> None:
        if not ARM_GCC or not ARM_GCC.exists() or not ARM_AR or not ARM_AR.exists():
            self.skipTest("Set CRA_WITNESS_TOOLCHAINS_DIR or install arm-none-eabi-gcc on PATH")
        work = self.tmp / "arm_gnu_ld"
        work.mkdir()

        ld_script = work / "cortex_m4.ld"
        ld_script.write_text(
            "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }\n"
            "SECTIONS {\n"
            "  .text : { *(.isr_vector*) *(.text*) *(.init) *(.fini) *(.rodata*) } > FLASH\n"
            "  .ARM.exidx : { *(.ARM.exidx*) } > FLASH\n"
            "  .data : { *(.data*) } > RAM AT > FLASH\n"
            "  .bss : { *(.bss*) *(COMMON) } > RAM\n"
            "}\n",
            encoding="utf-8",
        )

        # Third-party crypto archive (3 objects: 1 live, 1 pulled+dead-stripped via unused ODM diag obj, 1 unreferenced)
        (work / "chacha_core.c").write_text("int chacha20_step(int x) { return (x ^ 0x5A) + 13; }\n", encoding="utf-8")
        (work / "poly1305_legacy.c").write_text("int poly1305_legacy_tag(int x) { return x * 77 + 5; }\n", encoding="utf-8")
        (work / "des_unused.c").write_text("int des_crypt_old(int x) { return x ^ 0x99; }\n", encoding="utf-8")

        # Proprietary firmware objects (main + live sensor + unused diag stub pulling poly1305_legacy.o)
        (work / "odm_sensor.c").write_text(
            "int chacha20_step(int x);\nint odm_read_meter(int v) { return chacha20_step(v + 3); }\n",
            encoding="utf-8",
        )
        (work / "odm_diag_unused.c").write_text(
            "int poly1305_legacy_tag(int x);\nint odm_unused_diag(int v) { return poly1305_legacy_tag(v); }\n",
            encoding="utf-8",
        )
        (work / "main.c").write_text(
            "int odm_read_meter(int v);\n"
            "void Reset_Handler(void) { volatile int r = odm_read_meter(9); (void)r; while (1) {} }\n"
            "int main(void) { return odm_read_meter(4); }\n"
            "__attribute__((section(\".isr_vector\"))) void (* const vecs[2])(void) = { (void (*)(void))0x20010000, Reset_Handler };\n",
            encoding="utf-8",
        )

        cflags = ["-mcpu=cortex-m4", "-mthumb", "-Os", "-ffunction-sections", "-fdata-sections", "-c"]
        objs = {}
        for stem in ("chacha_core", "poly1305_legacy", "des_unused", "odm_sensor", "odm_diag_unused", "main"):
            out_o = work / f"{stem}.o"
            subprocess.run([str(ARM_GCC), *cflags, str(work / f"{stem}.c"), "-o", str(out_o)], check=True, capture_output=True)
            objs[stem] = out_o

        arch = work / "libchacha-1.2.0.a"
        subprocess.run(
            [str(ARM_AR), "rcs", str(arch), str(objs["chacha_core"]), str(objs["poly1305_legacy"]), str(objs["des_unused"])],
            check=True,
            capture_output=True,
        )

        elf_out = work / "real_cortex_m4.elf"
        map_out = work / "real_cortex_m4.map"
        # Pass odm_diag_unused.o before -lchacha so GNU ld pulls poly1305_legacy.o then --gc-sections discards both
        subprocess.run(
            [
                str(ARM_GCC),
                "-mcpu=cortex-m4",
                "-mthumb",
                "-T", str(ld_script),
                "--specs=nano.specs",
                "--specs=nosys.specs",
                "-Wl,-e,Reset_Handler",
                "-Wl,--gc-sections",
                f"-Wl,-Map={map_out}",
                str(objs["main"]),
                str(objs["odm_sensor"]),
                str(objs["odm_diag_unused"]),
                str(arch),
                "-o", str(elf_out),
            ],
            check=True,
            capture_output=True,
        )

        att = attest_artifacts(
            binary_path=elf_out,
            map_path=map_out,
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="real-gnu-ld-arm",
            redact_secret=b"real-arm-seed",
            ar_bin=str(ARM_AR),
        )
        self.assertEqual(att["binary_format"], "ELF32-ARM")
        self.assertEqual(att["linker_format"], "gnu_ld")
        self.assertGreaterEqual(att["exec_coverage_pct"], 98.0, att)
        self.assertLessEqual(att["exec_coverage_pct"], 102.0, att)

        chacha_comp = next(c for c in att["components"] if c["name"] == "chacha")
        self.assertEqual(chacha_comp["archive_total_objects"], 3)
        self.assertEqual(chacha_comp["live_linked_objects_count"], 1)
        self.assertGreaterEqual(chacha_comp["unreferenced_objects_count"], 1)

        trusted = {"chacha": sha256_file(arch)}
        ver = verify_bundle(
            binary_path=elf_out,
            bundle_path=Path(att["bundle_path"]),
            pub_pem=self.pub,
            expected_archive_digests=trusted,
            strict_trusted_digests=True,
        )
        self.assertEqual(ver["overall_verdict"], "PASS", ver)

        vex = evaluate_cve_vex(
            bundle_path=Path(att["bundle_path"]),
            pub_pem=self.pub,
            cve_id="CVE-2026-0001",
            component_query="chacha",
            affected_objects=["des_unused.o"],
            binary_path=elf_out,
            expected_archive_digests=trusted,
            strict_trusted_digests=True,
        )
        self.assertEqual(vex["vulnerabilities"][0]["analysis"]["state"], "not_affected")

    def test_02_real_llvm_lld_aarch64_elf64_via_zig(self) -> None:
        if not ZIG_BIN or not ZIG_BIN.exists():
            self.skipTest("Set CRA_WITNESS_TOOLCHAINS_DIR or install zig on PATH")
        work = self.tmp / "zig_lld"
        work.mkdir()

        (work / "hmac_sha256.c").write_text("int hmac_step(int a, int b) { return (a * 31) ^ (b + 7); }\n", encoding="utf-8")
        (work / "hmac_md4_old.c").write_text("int hmac_md4_weak(int x) { return x + 99; }\n", encoding="utf-8")
        (work / "odm_gw.c").write_text("int hmac_step(int, int);\nint odm_route(int x) { return hmac_step(x, 5); }\n", encoding="utf-8")
        (work / "start.c").write_text(
            "int odm_route(int);\n"
            "int _start(void) {\n"
            "  volatile int r = odm_route(12);\n"
            "  return r;\n"
            "}\n",
            encoding="utf-8",
        )

        objs = {}
        for stem in ("hmac_sha256", "hmac_md4_old", "odm_gw", "start"):
            out_o = work / f"{stem}.o"
            subprocess.run(
                [str(ZIG_BIN), "cc", "-target", "aarch64-linux-musl", "-O2", "-ffunction-sections", "-c", str(work / f"{stem}.c"), "-o", str(out_o)],
                check=True,
                capture_output=True,
            )
            objs[stem] = out_o

        arch = work / "libhmac-2.1.0.a"
        subprocess.run([str(ZIG_BIN), "ar", "rcs", str(arch), str(objs["hmac_sha256"]), str(objs["hmac_md4_old"])], check=True, capture_output=True)

        elf_out = work / "real_lld_gw.elf"
        map_out = work / "real_lld_gw.map"
        subprocess.run(
            [
                str(ZIG_BIN),
                "ld.lld",
                "--gc-sections",
                "-e", "_start",
                f"-Map={map_out}",
                str(objs["start"]),
                str(objs["odm_gw"]),
                str(arch),
                "-o", str(elf_out),
            ],
            check=True,
            capture_output=True,
        )

        att = attest_artifacts(
            binary_path=elf_out,
            map_path=map_out,
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="real-llvm-lld",
            redact_secret=b"real-lld-seed",
            ar_bin="/usr/bin/ar",
        )
        self.assertEqual(att["binary_format"], "ELF64-AArch64")
        self.assertEqual(att["linker_format"], "llvm_lld")
        self.assertEqual(att["exec_coverage_pct"], 100.0, att)

        hmac_comp = next(c for c in att["components"] if c["name"] == "hmac")
        self.assertEqual(hmac_comp["live_linked_objects_count"], 1)
        self.assertEqual(hmac_comp["unreferenced_objects_count"], 1)

        ver = verify_bundle(
            binary_path=elf_out,
            bundle_path=Path(att["bundle_path"]),
            pub_pem=self.pub,
            expected_archive_digests={"hmac": sha256_file(arch)},
            strict_trusted_digests=True,
        )
        self.assertEqual(ver["overall_verdict"], "PASS", ver)

    def test_03_real_apple_clang_ld64_wrap_link(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("Apple ld64 test requires macOS")
        work = self.tmp / "apple_ld64"
        work.mkdir()
        (work / "liblive.c").write_text("int util_add(int a, int b) { return a + b * 3; }\n", encoding="utf-8")
        (work / "libdead.c").write_text("int util_dead(int x) { return x * 41; }\n", encoding="utf-8")
        (work / "main.c").write_text(
            "int util_add(int a, int b);\nint main(void) { return util_add(2, 5) == 17 ? 0 : 1; }\n",
            encoding="utf-8",
        )

        for stem in ("liblive", "libdead"):
            subprocess.run(["/usr/bin/clang", "-Os", "-c", str(work / f"{stem}.c"), "-o", str(work / f"{stem}.o")], check=True)
        arch = work / "libutil-1.0.0.a"
        subprocess.run(["/usr/bin/ar", "rcs", str(arch), str(work / "liblive.o"), str(work / "libdead.o")], check=True)

        bin_out = work / "app_macho"
        att = wrap_link_command(
            compile_cmd=["/usr/bin/clang", "-Os", "-Wl,-dead_strip", "-Wl,-no_uuid", str(work / "main.c"), str(arch)],
            output_binary=bin_out,
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="real-apple-ld64",
            redact_secret=b"apple-seed",
            strip_binary=True,
        )
        self.assertIn("MachO64", att["binary_format"])
        self.assertEqual(att["linker_format"], "apple_ld64")
        self.assertGreaterEqual(att["exec_coverage_pct"], 98.0, att)
        ver = verify_bundle(bin_out, Path(att["bundle_path"]), self.pub)
        self.assertEqual(ver["overall_verdict"], "PASS", ver)

    def test_04_reproducible_pep517_wheel_and_isolated_venv_cli_mcp(self) -> None:
        package_root = ROOT
        if str(package_root) not in sys.path:
            sys.path.insert(0, str(package_root))
        import _build_backend  # noqa: E402

        dist1 = self.tmp / "dist1"
        dist2 = self.tmp / "dist2"
        dist1.mkdir()
        dist2.mkdir()
        prev_cwd = Path.cwd()
        try:
            os.chdir(package_root)
            whl1_name = _build_backend.build_wheel(str(dist1))
            sdist1_name = _build_backend.build_sdist(str(dist1))
            import time
            time.sleep(1.1)
            whl2_name = _build_backend.build_wheel(str(dist2))
            sdist2_name = _build_backend.build_sdist(str(dist2))
        finally:
            os.chdir(prev_cwd)
        self.assertEqual(whl1_name, whl2_name)
        self.assertEqual(sdist1_name, sdist2_name)
        self.assertEqual(sha256_file(dist1 / whl1_name), sha256_file(dist2 / whl2_name))
        self.assertEqual(sha256_file(dist1 / sdist1_name), sha256_file(dist2 / sdist2_name))

        # Install pure-python wheel into fresh isolated venv without network/setuptools
        venv_dir = self.tmp / "clean_venv"
        venv.create(str(venv_dir), with_pip=False)
        vpy = venv_dir / "bin" / "python"
        site_dir = Path(
            subprocess.check_output(
                [str(vpy), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                text=True,
            ).strip()
        )
        with zipfile.ZipFile(dist1 / whl1_name, "r") as zf:
            zf.extractall(site_dir)

        # Write console script wrappers like pip does
        bin_dir = venv_dir / "bin"
        for script_name, mod_func in (
            ("cra-witness", "cra_witness.cli:cli_main"),
            ("cra-witness-mcp", "cra_witness.mcp_server:main"),
        ):
            mod, fn = mod_func.split(":")
            sc = bin_dir / script_name
            sc.write_text(f"#!{vpy}\nimport sys\nfrom {mod} import {fn}\nsys.exit({fn}())\n", encoding="utf-8")
            sc.chmod(0o755)

        # Verify installed CLI & MCP work from /tmp strictly OUTSIDE repo directory
        out_cli = subprocess.run(
            [str(bin_dir / "cra-witness"), "inspect-binary", "--bin", sys.executable],
            cwd="/tmp",
            capture_output=True,
            text=True,
            check=True,
        )
        cli_json = json.loads(out_cli.stdout)
        if sys.platform == "darwin":
            self.assertIn("MachO64", cli_json["format"])
        else:
            self.assertIn("ELF", cli_json["format"])

        out_demo = subprocess.run(
            [str(bin_dir / "cra-witness"), "demo", "--json"],
            cwd="/tmp",
            capture_output=True,
            text=True,
            check=True,
        )
        demo_json = json.loads(out_demo.stdout)
        self.assertTrue(demo_json["all_assertions_passed"], demo_json)

        mcp_reqs = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            + "\n"
        )
        out_mcp = subprocess.run(
            [str(bin_dir / "cra-witness-mcp")],
            cwd="/tmp",
            input=mcp_reqs,
            capture_output=True,
            text=True,
            check=True,
        )
        resps = [json.loads(ln) for ln in out_mcp.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(resps), 2)
        self.assertEqual(resps[0]["result"]["serverInfo"]["version"], "0.3.2")
        self.assertEqual(len(resps[1]["result"]["tools"]), 5)


if __name__ == "__main__":
    unittest.main()
