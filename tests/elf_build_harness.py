"""Synthetic ELF + Linker Map unit fixture generator (execution_origin = 'synthetic_unit_fixture').

Compiles genuine C object files via Apple clang (`arm-none-eabi` / `aarch64-unknown-linux-gnu`) and
generates controlled ELF binaries and linker map fixtures for parser and verifier edge-case tests.
For true external GNU ld and LLVM lld execution tests, see `tests/test_real_toolchains.py`.
"""

from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path
from typing import Any


def _extract_elf_exec_sections(obj_path: Path) -> list[tuple[str, bytes]]:
    data = obj_path.read_bytes()
    ei_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    if ei_class == 1:
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 46)
    else:
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)

    shstr_off_hdr = e_shoff + e_shstrndx * e_shentsize
    if ei_class == 1:
        _, _, _, _, str_off, str_sz, *_ = struct.unpack_from(f"{endian}IIIIIIIIII", data, shstr_off_hdr)
    else:
        _, _, _, _, str_off, str_sz, *_ = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, shstr_off_hdr)
    shstr = data[str_off : str_off + str_sz]

    out: list[tuple[str, bytes]] = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if ei_class == 1:
            sh_name, sh_type, sh_flags, _, sh_off, sh_sz, *_ = struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
        else:
            sh_name, sh_type, sh_flags, _, sh_off, sh_sz, *_ = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
        if sh_type != 8 and (sh_flags & 0x4) and sh_sz > 0:
            end = shstr.find(b"\x00", sh_name)
            name = shstr[sh_name : (end if end != -1 else len(shstr))].decode("utf-8", errors="replace")
            out.append((name, data[sh_off : sh_off + sh_sz]))
    return out


def _write_elf_binary(
    out_path: Path,
    bits: int,
    e_machine: int,
    sections: list[tuple[str, int, bytes]],
) -> None:
    shstrtab = bytearray(b"\x00")
    name_offsets: list[int] = []
    for name, _vma, _payload in sections:
        name_offsets.append(len(shstrtab))
        shstrtab.extend(name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    ehdr_size = 52 if bits == 32 else 64
    shent_size = 40 if bits == 32 else 64
    phdr_size = 32 if bits == 32 else 56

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
    e_shstrndx = e_shnum - 1

    phdrs = bytearray()
    for (_name, vma, payload), foff in zip(sections, sec_file_offsets):
        if bits == 32:
            phdrs.extend(struct.pack("<IIIIIIII", 1, foff, vma, vma, len(payload), len(payload), 0x5, 16))
        else:
            phdrs.extend(struct.pack("<IIQQQQQQ", 1, 0x5, foff, vma, vma, len(payload), len(payload), 16))

    shdrs = bytearray(b"\x00" * shent_size)
    for (_name, vma, payload), noff, foff in zip(sections, name_offsets, sec_file_offsets):
        if bits == 32:
            shdrs.extend(struct.pack("<IIIIIIIIII", noff, 1, 0x6, vma, foff, len(payload), 0, 0, 16, 0))
        else:
            shdrs.extend(struct.pack("<IIQQQQIIQQ", noff, 1, 0x6, vma, foff, len(payload), 0, 0, 16, 0))
    if bits == 32:
        shdrs.extend(struct.pack("<IIIIIIIIII", shstrtab_name_off, 3, 0, 0, shstr_file_off, len(shstrtab), 0, 0, 1, 0))
    else:
        shdrs.extend(struct.pack("<IIQQQQIIQQ", shstrtab_name_off, 3, 0, 0, shstr_file_off, len(shstrtab), 0, 0, 1, 0))

    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = 1 if bits == 32 else 2
    e_ident[5] = 1
    e_ident[6] = 1
    entry = sections[0][1] if sections else 0

    if bits == 32:
        ehdr = bytes(e_ident) + struct.pack(
            "<HHIIIIIHHHHHH",
            2, e_machine, 1, entry, ehdr_size, e_shoff, 0, ehdr_size, phdr_size, len(sections), shent_size, e_shnum, e_shstrndx
        )
    else:
        ehdr = bytes(e_ident) + struct.pack(
            "<HHIQQQIHHHHHH",
            2, e_machine, 1, entry, ehdr_size, e_shoff, 0, ehdr_size, phdr_size, len(sections), shent_size, e_shnum, e_shstrndx
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(ehdr + phdrs + body + shdrs)


def _compile_c_obj(target: str, src_path: Path, obj_path: Path) -> list[tuple[str, bytes]]:
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["/usr/bin/clang", f"--target={target}", "-Os", "-ffunction-sections", "-fdata-sections", "-c", str(src_path), "-o", str(obj_path)],
        check=True,
        capture_output=True,
    )
    return _extract_elf_exec_sections(obj_path)


def _create_archive(objs: list[Path], archive_path: Path) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    if archive_path.exists():
        archive_path.unlink()
    subprocess.run(["/usr/bin/ar", "rcs", str(archive_path), *[str(o) for o in objs]], check=True, capture_output=True)


def build_zephyr_arm_fixture(root: Path) -> dict[str, Any]:
    """Synthetic fixture modeling a Zephyr RTOS ARM Cortex-M ELF32 + GNU ld map with alignment fill."""
    src_dir = root / "src"
    build_dir = root / "build"
    libs_dir = build_dir / "libs"
    src_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "aes_gcm.c": "int mbedtls_gcm_auth(int a, int b) { return (a ^ 0x5A) + (b << 1); }\n",
        "sha256_hw.c": "int mbedtls_sha256_block(int x) { return (x * 33) ^ 0xA5A5; }\n",
        "pkcs12_legacy.c": "int mbedtls_pkcs12_legacy(int x) { return x + 999; }\n",
        "des_deprecated.c": "int mbedtls_des_crypt(int x) { return x ^ 0x1234; }\n",
        "lwip_tcp.c": "int lwip_tcp_rx_fastpath(int port, int len) { return port + len * 2; }\n",
        "lwip_telnet_dbg.c": "int lwip_telnet_shell(int c) { return c - 17; }\n",
        "odm_valve_ctrl.c": "int mbedtls_gcm_auth(int,int); int lwip_tcp_rx_fastpath(int,int); int odm_valve_step(int p){ return mbedtls_gcm_auth(p,3) + lwip_tcp_rx_fastpath(443, p); }\n",
        "odm_main.c": "int odm_valve_step(int); int mbedtls_sha256_block(int); int main(void){ return odm_valve_step(7) + mbedtls_sha256_block(11); }\n",
    }
    compiled: dict[str, tuple[Path, list[tuple[str, bytes]]]] = {}
    for fname, code in files.items():
        sp = src_dir / fname
        sp.write_text(code, encoding="utf-8")
        op = build_dir / "objs" / fname.replace(".c", ".c.o")
        compiled[fname] = (op, _compile_c_obj("arm-none-eabi", sp, op))

    mbedtls_arch = libs_dir / "libmbedtls-3.6.0.a"
    lwip_arch = libs_dir / "liblwip-2.2.0.a"
    _create_archive(
        [compiled[k][0] for k in ("aes_gcm.c", "sha256_hw.c", "pkcs12_legacy.c", "des_deprecated.c")],
        mbedtls_arch,
    )
    _create_archive([compiled[k][0] for k in ("lwip_tcp.c", "lwip_telnet_dbg.c")], lwip_arch)

    live_specs = [
        (".text.main", compiled["odm_main.c"][0].as_posix(), compiled["odm_main.c"][1][0][1]),
        (".text.odm_valve_step", compiled["odm_valve_ctrl.c"][0].as_posix(), compiled["odm_valve_ctrl.c"][1][0][1]),
        (".text.mbedtls_gcm_auth", f"{mbedtls_arch}(aes_gcm.c.o)", compiled["aes_gcm.c"][1][0][1]),
        (".text.mbedtls_sha256_block", f"{mbedtls_arch}(sha256_hw.c.o)", compiled["sha256_hw.c"][1][0][1]),
        (".text.lwip_tcp_rx_fastpath", f"{lwip_arch}(lwip_tcp.c.o)", compiled["lwip_tcp.c"][1][0][1]),
    ]
    dead_specs = [
        (".text.mbedtls_pkcs12_legacy", f"{mbedtls_arch}(pkcs12_legacy.c.o)", len(compiled["pkcs12_legacy.c"][1][0][1])),
        (".text.lwip_telnet_shell", f"{lwip_arch}(lwip_telnet_dbg.c.o)", len(compiled["lwip_telnet_dbg.c"][1][0][1])),
    ]

    vma = 0x08000100
    text_blob = bytearray()
    map_rows: list[str] = []
    for sec_name, obj_ref, payload in live_specs:
        pad = (4 - (len(text_blob) % 4)) % 4
        if pad:
            map_rows.append(f" *fill*         0x{vma:08x}        0x{pad:x} 00")
            text_blob.extend(b"\x00" * pad)
            vma += pad
        map_rows.append(f" {sec_name:<15} 0x{vma:08x}       0x{len(payload):x} {obj_ref}")
        text_blob.extend(payload)
        vma += len(payload)

    fill_tail = 8
    map_rows.append(f" *fill*         0x{vma:08x}        0x{fill_tail:x} 00")
    text_blob.extend(b"\x00" * fill_tail)

    elf_path = build_dir / "zephyr.elf"
    _write_elf_binary(elf_path, bits=32, e_machine=40, sections=[(".text", 0x08000100, bytes(text_blob))])

    map_text = [
        "Archive member included to satisfy reference by file (symbol)",
        "",
        f"{mbedtls_arch}(aes_gcm.c.o)    {compiled['odm_valve_ctrl.c'][0]} (mbedtls_gcm_auth)",
        f"{mbedtls_arch}(sha256_hw.c.o)  {compiled['odm_main.c'][0]} (mbedtls_sha256_block)",
        f"{mbedtls_arch}(pkcs12_legacy.c.o) {compiled['odm_main.c'][0]} (legacy_hook)",
        f"{lwip_arch}(lwip_tcp.c.o)      {compiled['odm_valve_ctrl.c'][0]} (lwip_tcp_rx_fastpath)",
        "",
        "Discarded input sections",
        "",
    ]
    for sec_name, obj_ref, sz in dead_specs:
        map_text.append(f" {sec_name}")
        map_text.append(f"                0x00000000       0x{sz:x} {obj_ref}")

    map_text.extend([
        "",
        "Memory Configuration",
        "Name             Origin             Length             Attributes",
        "FLASH            0x08000000         0x00080000         xr",
        "",
        "Linker script and memory map",
        "",
        f".text           0x08000100     0x{len(text_blob):x}",
        " *(.text .text.*)",
        *map_rows,
        "",
        "Cross Reference Table",
        "Symbol                                            File",
    ])
    map_path = build_dir / "zephyr.map"
    map_path.write_text("\n".join(map_text) + "\n", encoding="utf-8")

    return {
        "execution_origin": "synthetic_unit_fixture",
        "ecosystem": "Synthetic Zephyr RTOS Fixture (ARM Cortex-M ELF32 + GNU ld map)",
        "binary_path": elf_path,
        "map_path": map_path,
        "archives": {"mbedtls": mbedtls_arch, "lwip": lwip_arch},
        "proprietary_objs": [str(compiled["odm_main.c"][0]), str(compiled["odm_valve_ctrl.c"][0])],
    }


def build_espidf_smart_meter_fixture(root: Path) -> dict[str, Any]:
    """Synthetic fixture modeling an ESP-IDF split `.iram0.text`/`.flash.text` GNU ld map + compile_commands.json."""
    src_dir = root / "main"
    build_dir = root / "build"
    libs_dir = build_dir / "esp_libs"
    src_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "meter_isr.c": "int sample_ct_sensor_isr(int raw) { return (raw * 17) >> 2; }\n",
        "meter_dlms_core.c": "int mbedtls_ecdsa_verify(int); int dlms_parse_frame(int b) { return mbedtls_ecdsa_verify(b + 1); }\n",
        "ecdsa_p256.c": "int mbedtls_ecdsa_verify(int s) { return (s ^ 0x33) + 19; }\n",
        "md5_weak.c": "int mbedtls_md5_update(int x) { return x * 5; }\n",
        "mqtt_tls.c": "int mqtt_publish_telemetry(int topic_id, int watt) { return topic_id * 100 + watt; }\n",
        "ota_unreferenced.c": "int ota_http_deprecated(int v) { return v + 77; }\n",
    }
    compiled: dict[str, tuple[Path, list[tuple[str, bytes]]]] = {}
    cc_entries = []
    for fname, code in files.items():
        sp = src_dir / fname
        sp.write_text(code, encoding="utf-8")
        op = build_dir / "CMakeFiles" / fname.replace(".c", ".c.obj")
        compiled[fname] = (op, _compile_c_obj("arm-none-eabi", sp, op))
        cc_entries.append(
            {
                "directory": str(build_dir),
                "command": f"arm-none-eabi-gcc -Os -ffunction-sections -fdata-sections -fstack-protector-strong -c {sp} -o {op}",
                "file": str(sp),
            }
        )

    cc_path = build_dir / "compile_commands.json"
    cc_path.write_text(json.dumps(cc_entries, indent=2), encoding="utf-8")

    mbedtls_arch = libs_dir / "libmbedtls-3.5.2.a"
    mqtt_arch = libs_dir / "libesp_mqtt-1.8.0.a"
    _create_archive([compiled["ecdsa_p256.c"][0], compiled["md5_weak.c"][0]], mbedtls_arch)
    _create_archive([compiled["mqtt_tls.c"][0], compiled["ota_unreferenced.c"][0]], mqtt_arch)

    iram_payload = compiled["meter_isr.c"][1][0][1]
    flash_parts = [
        (".text.very_long_dlms_frame_authentication_symbol_name", str(compiled["meter_dlms_core.c"][0]), compiled["meter_dlms_core.c"][1][0][1]),
        (".text.mbedtls_ecdsa_verify", f"{mbedtls_arch}(ecdsa_p256.c.obj)", compiled["ecdsa_p256.c"][1][0][1]),
        (".text.mqtt_publish_telemetry", f"{mqtt_arch}(mqtt_tls.c.obj)", compiled["mqtt_tls.c"][1][0][1]),
    ]

    flash_blob = bytearray()
    flash_map_lines: list[str] = []
    vma_flash = 0x400D0020
    for sec, obj, pl in flash_parts:
        if len(sec) > 20:
            flash_map_lines.append(f" {sec}")
            flash_map_lines.append(f"                0x{vma_flash:08x}       0x{len(pl):x} {obj}")
        else:
            flash_map_lines.append(f" {sec:<15} 0x{vma_flash:08x}       0x{len(pl):x} {obj}")
        flash_blob.extend(pl)
        vma_flash += len(pl)

    elf_path = build_dir / "smart_meter_esp32.elf"
    _write_elf_binary(
        elf_path,
        bits=32,
        e_machine=40,
        sections=[
            (".iram0.text", 0x40080000, iram_payload),
            (".flash.text", 0x400D0020, bytes(flash_blob)),
        ],
    )

    md5_sz = len(compiled["md5_weak.c"][1][0][1])
    map_text = [
        "Archive member included to satisfy reference by file (symbol)",
        "",
        f"{mbedtls_arch}(ecdsa_p256.c.obj) {compiled['meter_dlms_core.c'][0]} (mbedtls_ecdsa_verify)",
        f"{mbedtls_arch}(md5_weak.c.obj) {compiled['meter_dlms_core.c'][0]} (legacy_digest)",
        f"{mqtt_arch}(mqtt_tls.c.obj) {compiled['meter_dlms_core.c'][0]} (mqtt_publish_telemetry)",
        "",
        "Discarded input sections",
        "",
        f" .text.mbedtls_md5_update 0x00000000 0x{md5_sz:x} {mbedtls_arch}(md5_weak.c.obj)",
        "",
        "Linker script and memory map",
        "",
        ".iram0.text",
        f"                0x40080000     0x{len(iram_payload):x}",
        f" .iram0.text.isr 0x40080000    0x{len(iram_payload):x} {compiled['meter_isr.c'][0]}",
        "",
        f".flash.text     0x400d0020     0x{len(flash_blob):x}",
        " *(.flash.text .text.*)",
        *flash_map_lines,
        "",
    ]
    map_path = build_dir / "smart_meter_esp32.map"
    map_path.write_text("\n".join(map_text), encoding="utf-8")

    return {
        "execution_origin": "synthetic_unit_fixture",
        "ecosystem": "Synthetic ESP-IDF Fixture (Split IRAM/Flash ELF32 + Wrapped GNU ld)",
        "binary_path": elf_path,
        "map_path": map_path,
        "compile_commands_path": cc_path,
        "archives": {"mbedtls": mbedtls_arch, "esp_mqtt": mqtt_arch},
        "proprietary_objs": [str(compiled["meter_isr.c"][0]), str(compiled["meter_dlms_core.c"][0])],
    }


def build_lld_aarch64_fixture(root: Path) -> dict[str, Any]:
    """Synthetic fixture modeling an AArch64 ELF64 binary + LLVM lld tabular map."""
    src_dir = root / "src"
    build_dir = root / "build"
    libs_dir = build_dir / "libs"
    src_dir.mkdir(parents=True, exist_ok=True)

    files = {
        "gateway_router.c": "int wireguard_noise_step(int k); int route_packet(int fd, int sz) { return wireguard_noise_step(fd + sz); }\n",
        "noise_handshake.c": "int wireguard_noise_step(int k) { return (k * 13) ^ 0x77; }\n",
        "rc4_legacy.c": "int wireguard_rc4_unused(int x) { return x + 1; }\n",
    }
    compiled: dict[str, tuple[Path, list[tuple[str, bytes]]]] = {}
    for fname, code in files.items():
        sp = src_dir / fname
        sp.write_text(code, encoding="utf-8")
        op = build_dir / fname.replace(".c", ".o")
        compiled[fname] = (op, _compile_c_obj("aarch64-unknown-linux-gnu", sp, op))

    wg_arch = libs_dir / "libwireguard-1.0.2022.a"
    _create_archive([compiled["noise_handshake.c"][0], compiled["rc4_legacy.c"][0]], wg_arch)

    gw_pl = compiled["gateway_router.c"][1][0][1]
    noise_pl = compiled["noise_handshake.c"][1][0][1]
    pad_between = (16 - (len(gw_pl) % 16)) % 16
    text_blob = gw_pl + (b"\x00" * pad_between) + noise_pl

    elf_path = build_dir / "edge_daemon_aarch64.elf"
    _write_elf_binary(elf_path, bits=64, e_machine=183, sections=[(".text", 0x401000, text_blob)])

    vma1 = 0x401000
    vma2 = vma1 + len(gw_pl) + pad_between
    lld_map = "\n".join([
        "             VMA              LMA     Size Align Out     In      Symbol",
        f"          {vma1:x}           {vma1:x} {len(text_blob):8x}    16 .text",
        f"          {vma1:x}           {vma1:x} {len(gw_pl):8x}     4         {compiled['gateway_router.c'][0]}:(.text.route_packet)",
        f"          {vma1:x}           {vma1:x} {len(gw_pl):8x}     1                 route_packet",
        f"          {vma2:x}           {vma2:x} {len(noise_pl):8x}     4         {wg_arch}(noise_handshake.o):(.text.wireguard_noise_step)",
        f"          {vma2:x}           {vma2:x} {len(noise_pl):8x}     1                 wireguard_noise_step",
    ]) + "\n"
    map_path = build_dir / "edge_daemon_aarch64.lld.map"
    map_path.write_text(lld_map, encoding="utf-8")

    return {
        "execution_origin": "synthetic_unit_fixture",
        "ecosystem": "Synthetic Buildroot/OpenWrt Fixture (AArch64 ELF64 + LLVM lld)",
        "binary_path": elf_path,
        "map_path": map_path,
        "archives": {"wireguard": wg_arch},
        "proprietary_objs": [str(compiled["gateway_router.c"][0])],
    }
