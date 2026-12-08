"""Self-contained zero-clone quickstart demonstration packaged inside cra-witness."""

from __future__ import annotations

import base64
import json
import struct
import tempfile
from pathlib import Path
from typing import Any

from ._version import __version__
from .acceptance import evaluate_release_policy
from .attestor import attest_artifacts
from .binary_inspect import sha256_file
from .crypto_dsse import generate_ecdsa_p256_keypair


def _write_minimal_elf32_arm(out_path: Path, sections: list[tuple[str, int, bytes]]) -> None:
    shstrtab = bytearray(b"\x00")
    name_offsets: list[int] = []
    for name, _vma, _payload in sections:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    ehdr_size, phdr_size, shent_size = 52, 32, 40
    body = bytearray()
    sec_file_offsets: list[int] = []
    cur_off = ehdr_size + phdr_size * len(sections)

    for _name, _vma, payload in sections:
        pad = (16 - (cur_off % 16)) % 16
        body.extend(b"\x00" * pad)
        cur_off += pad
        sec_file_offsets.append(cur_off)
        body.extend(payload)
        cur_off += len(payload)

    shstr_file_off = cur_off
    body.extend(shstrtab)
    cur_off += len(shstrtab)
    pad_sh = (8 - (cur_off % 8)) % 8
    body.extend(b"\x00" * pad_sh)
    cur_off += pad_sh
    e_shoff = cur_off
    e_shnum = 2 + len(sections)

    phdrs = bytearray()
    for (_name, vma, payload), foff in zip(sections, sec_file_offsets):
        phdrs.extend(struct.pack("<IIIIIIII", 1, foff, vma, vma, len(payload), len(payload), 0x5, 16))

    shdrs = bytearray(b"\x00" * shent_size)
    for (_name, vma, payload), noff, foff in zip(sections, name_offsets, sec_file_offsets):
        shdrs.extend(struct.pack("<IIIIIIIIII", noff, 1, 0x6, vma, foff, len(payload), 0, 0, 16, 0))
    shdrs.extend(struct.pack("<IIIIIIIIII", shstrtab_name_off, 3, 0, 0, shstr_file_off, len(shstrtab), 0, 0, 1, 0))

    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 1
    e_ident[5] = 1
    e_ident[6] = 1
    entry = sections[0][1] if sections else 0
    ehdr = bytes(e_ident) + struct.pack(
        "<HHIIIIIHHHHHH",
        2,
        40,  # EM_ARM
        1,
        entry,
        ehdr_size,
        e_shoff,
        0,
        ehdr_size,
        phdr_size,
        len(sections),
        shent_size,
        e_shnum,
        e_shnum - 1,
    )
    out_path.write_bytes(ehdr + phdrs + body + shdrs)


def _write_ar_archive(archive_path: Path, members: list[tuple[str, bytes]]) -> None:
    """Writes a standard GNU/BSD compatible ar archive without spawning ranlib on dummy objects."""
    buf = bytearray(b"!<arch>\n")
    for name, payload in members:
        tag = f"{name}/"
        if len(tag) > 16:
            raise ValueError(f"Archive member name too long for standard ar header: {name}")
        header = f"{tag:<16}{'0':<12}{'0':<6}{'0':<6}{'100644':<8}{len(payload):<10}`\n".encode("ascii")
        buf.extend(header)
        buf.extend(payload)
        if len(payload) % 2 == 1:
            buf.extend(b"\n")
    archive_path.write_bytes(bytes(buf))


def run_quickstart_demo() -> dict[str, Any]:
    """
    Runs a self-contained out-of-the-box demonstration after `pip install`:
    1. Synthesizes an ARM Cortex-M4 ELF32 firmware binary + GNU ld map + static archive
       (no proprietary source exported, `pkcs12_old.o` dead-stripped).
    2. Signs DSSE ECDSA P-256 + in-toto v1 + SLSA v1.0 + CycloneDX 1.6 CDXA bundle.
    3. Evaluates buyer Acceptance-as-Code policy (`ACCEPT` on clean drop).
    4. Runs negative control with trojan upstream `.a` digest mismatch (`REJECT`).
    """
    with tempfile.TemporaryDirectory(prefix="cra_witness_quickstart_") as td:
        work = Path(td)
        priv = work / "odm_priv.pem"
        pub = work / "odm_pub.pem"
        generate_ecdsa_p256_keypair(priv, pub)

        arch = work / "libmbedtls-3.6.0.a"
        _write_ar_archive(
            arch,
            [
                ("aes_gcm.o", b"AESGCM"),
                ("pkcs12_old.o", b"PKCS12"),
                ("des_old.o", b"DESOLD"),
            ],
        )

        fw = work / "smart_meter.elf"
        _write_minimal_elf32_arm(
            fw,
            [
                (".isr_vector", 0x08000000, b"\x00\x00\x01\x20\x41\x00\x00\x08" * 4),
                (".text", 0x08000100, b"\x00\xbf" * 160),
            ],
        )

        map_path = work / "smart_meter.map"
        map_path.write_text(
            "Archive member included to satisfy reference by file (symbol)\n\n"
            f"{arch}(aes_gcm.o)\n"
            "                              odm_app.o (mbedtls_gcm_auth)\n"
            f"{arch}(pkcs12_old.o)\n"
            "                              odm_diag.o (mbedtls_pkcs12_legacy)\n\n"
            "Discarded input sections\n\n"
            f" .text.mbedtls_pkcs12_legacy 0x00000000 0x40 {arch}(pkcs12_old.o)\n\n"
            "Memory Configuration\n\nLinker script and memory map\n\n"
            ".isr_vector     0x08000000       0x20\n"
            " .isr_vector    0x08000000       0x20 startup.o\n\n"
            ".text           0x08000100      0x140\n"
            " .text.odm_main 0x08000100       0x90 main.o\n"
            " .text.secret_meter\n"
            "                0x08000190       0x50 secret_odm_core.o\n"
            f" .text.aes_gcm  0x080001e0       0x60 {arch}(aes_gcm.o)\n",
            encoding="utf-8",
        )

        att = attest_artifacts(
            binary_path=fw,
            map_path=map_path,
            priv_pem=priv,
            pub_pem=pub,
            key_id="quickstart-odm-key",
            redact_secret=b"quickstart-salt",
        )
        bundle_path = Path(att["bundle_path"])
        payload_text = base64.b64decode(json.loads(bundle_path.read_text("utf-8"))["payload"]).decode("utf-8")
        zero_source_leak = "secret_odm_core" not in payload_text and str(work) not in payload_text

        clean_policy = {
            "policy_id": "quickstart-accept-v1",
            "policy_name": "Quickstart Incoming Firmware Release Gate",
            "min_coverage_pct": 95.0,
            "max_lto_opaque_pct": 5.0,
            "strict_trusted_digests": True,
            "trusted_digests": {"mbedtls": sha256_file(arch)},
            "vex_rules": [
                {
                    "cve_id": "CVE-2026-DEMO-PKCS12",
                    "component": "mbedtls",
                    "affected_objects": ["pkcs12_old.o"],
                }
            ],
        }
        accept_res = evaluate_release_policy(fw, bundle_path, clean_policy, pub_pem=pub)

        tamper_policy = dict(clean_policy)
        tamper_policy["trusted_digests"] = {"mbedtls": "0" * 64}
        reject_res = evaluate_release_policy(fw, bundle_path, tamper_policy, pub_pem=pub)

        return {
            "cra_witness_version": __version__,
            "execution_origin": "synthetic_unit_fixture",
            "binary_format": att["binary_format"],
            "linker_format": att["linker_format"],
            "exec_coverage_pct": att["exec_coverage_pct"],
            "zero_source_leak": zero_source_leak,
            "proprietary_sources_exported": 0,
            "clean_release_decision": accept_res["decision"],
            "dead_stripped_vex_state": accept_res["vex_results"][0]["state"],
            "tampered_archive_decision": reject_res["decision"],
            "tampered_blocking_reasons": reject_res["blocking_reasons"],
            "all_assertions_passed": (
                zero_source_leak
                and accept_res["decision"] == "ACCEPT"
                and accept_res["vex_results"][0]["state"] == "not_affected"
                and reject_res["decision"] == "REJECT"
            ),
        }
