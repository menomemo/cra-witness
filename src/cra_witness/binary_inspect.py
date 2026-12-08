"""Pure-Python ELF32/ELF64 and Mach-O 64-bit executable-byte inspector.

Reads actual shipped binary headers directly from disk so verifiers never
rely blindly on self-reported linker totals inside an attestation bundle.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any

ELF_MAGIC = b"\x7fELF"
MACHO_MAGIC_64_LE = 0xFEEDFACF

# ELF constants
SHF_EXECINSTR = 0x4
SHT_NULL = 0
SHT_NOBITS = 8
PT_LOAD = 1
PF_X = 0x1

ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "ARM",
    62: "x86_64",
    94: "Xtensa",
    183: "AArch64",
    243: "RISC-V",
}

# Mach-O constants
LC_SEGMENT_64 = 0x19
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400


def sha256_file(path: Path) -> str:
    """Computes lowercase hex SHA-256 of a file using 64 KiB chunks."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _inspect_elf(data: bytes) -> dict[str, Any]:
    if len(data) < 52:
        raise ValueError("Truncated ELF header")

    ei_class = data[4]  # 1 = ELF32, 2 = ELF64
    ei_data = data[5]   # 1 = LE, 2 = BE
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF class={ei_class}, endian={ei_data}")

    endian = "<" if ei_data == 1 else ">"
    bits = 32 if ei_class == 1 else 64

    if ei_class == 1:
        _, e_machine, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)
        )
    else:
        _, e_machine, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
        )

    arch = ELF_MACHINES.get(e_machine, f"machine_{e_machine}")
    fmt_label = f"ELF{bits}-{arch}"
    exec_sections: list[dict[str, Any]] = []
    total_exec_bytes = 0
    measurement_source = "elf_section_headers"

    if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (40 if ei_class == 1 else 64):
        shstr_blob = b""
        if 0 <= e_shstrndx < e_shnum:
            shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize
            if shstr_hdr_off + e_shentsize <= len(data):
                if ei_class == 1:
                    _, _, _, _, sh_off, sh_sz, _, _, _, _ = struct.unpack_from(
                        f"{endian}IIIIIIIIII", data, shstr_hdr_off
                    )
                else:
                    _, _, _, _, sh_off, sh_sz, _, _, _, _ = struct.unpack_from(
                        f"{endian}IIQQQQIIQQ", data, shstr_hdr_off
                    )
                if sh_off + sh_sz <= len(data):
                    shstr_blob = data[sh_off : sh_off + sh_sz]

        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if off + e_shentsize > len(data):
                break
            if ei_class == 1:
                sh_name, sh_type, sh_flags, sh_addr, _, sh_size, _, _, sh_addralign, _ = (
                    struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, _, sh_size, _, _, sh_addralign, _ = (
                    struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
                )

            if sh_type != SHT_NULL and sh_type != SHT_NOBITS and (sh_flags & SHF_EXECINSTR) and sh_size > 0:
                name = _read_cstr(shstr_blob, sh_name) or f"sec_{idx}"
                exec_sections.append(
                    {
                        "name": name,
                        "addr": hex(sh_addr),
                        "size_bytes": int(sh_size),
                        "align": int(sh_addralign),
                    }
                )
                total_exec_bytes += int(sh_size)

    if total_exec_bytes == 0 and e_phoff > 0 and e_phnum > 0:
        measurement_source = "elf_program_headers_pt_load_exec"
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if off + e_phentsize > len(data):
                break
            if ei_class == 1:
                p_type, _, p_vaddr, _, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    f"{endian}IIIIIIII", data, off
                )
            else:
                p_type, p_flags, _, p_vaddr, _, p_filesz, p_memsz, p_align = struct.unpack_from(
                    f"{endian}IIQQQQQQ", data, off
                )
            if p_type == PT_LOAD and (p_flags & PF_X) and p_filesz > 0:
                exec_sections.append(
                    {
                        "name": f"PT_LOAD_X_{idx}",
                        "addr": hex(p_vaddr),
                        "size_bytes": int(p_filesz),
                        "memsz_bytes": int(p_memsz),
                        "align": int(p_align),
                    }
                )
                total_exec_bytes += int(p_filesz)

    return {
        "format": fmt_label,
        "arch": arch,
        "bits": bits,
        "measurement_source": measurement_source,
        "exec_bytes": total_exec_bytes,
        "primary_text_bytes": sum(
            s["size_bytes"] for s in exec_sections if s["name"] in {".text", ".flash.text", ".iram0.text"}
        ) or total_exec_bytes,
        "exec_sections": exec_sections,
    }


def _inspect_macho64(data: bytes) -> dict[str, Any]:
    if len(data) < 32:
        raise ValueError("Truncated Mach-O 64-bit header")
    magic, cputype, _, _, ncmds, sizeofcmds, _ = struct.unpack_from("<IIIIIII", data, 0)
    if magic != MACHO_MAGIC_64_LE:
        raise ValueError(f"Unsupported Mach-O magic {hex(magic)}")

    arch = "ARM64" if (cputype & 0x00FFFFFF) == 12 else f"cpu_{cputype}"
    exec_sections: list[dict[str, Any]] = []
    total_exec_bytes = 0
    primary_text_bytes = 0

    pos = 32
    end_cmds = min(len(data), 32 + sizeofcmds)
    for _ in range(ncmds):
        if pos + 8 > end_cmds:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname_raw, _, _, _, _, _, _, nsects, _ = struct.unpack_from("<16sQQQQIIII", data, pos + 8)
            segname = segname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            sec_pos = pos + 72
            for _s in range(nsects):
                if sec_pos + 80 > pos + cmdsize:
                    break
                sectname_raw, s_seg_raw, addr, size, _, _, _, _, flags, _, _, _ = struct.unpack_from(
                    "<16s16sQQIIIIIIII", data, sec_pos
                )
                sectname = sectname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                s_seg = s_seg_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                has_instr = bool(flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
                if (segname == "__TEXT" or s_seg == "__TEXT") and has_instr and size > 0:
                    exec_sections.append(
                        {
                            "name": f"{s_seg},{sectname}",
                            "addr": hex(addr),
                            "size_bytes": int(size),
                        }
                    )
                    total_exec_bytes += int(size)
                    if sectname == "__text":
                        primary_text_bytes += int(size)
                sec_pos += 80
        pos += cmdsize

    return {
        "format": f"MachO64-{arch}",
        "arch": arch,
        "bits": 64,
        "measurement_source": "macho_lc_segment_64",
        "exec_bytes": total_exec_bytes,
        "primary_text_bytes": primary_text_bytes or total_exec_bytes,
        "exec_sections": exec_sections,
    }


def inspect_binary_executable_bytes(binary_path: Path) -> dict[str, Any]:
    """Parses ELF32/64 or Mach-O 64-bit headers from disk to measure true executable bytes."""
    data = binary_path.read_bytes()
    file_size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    if data[:4] == ELF_MAGIC:
        parsed = _inspect_elf(data)
    elif len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == MACHO_MAGIC_64_LE:
        parsed = _inspect_macho64(data)
    else:
        raise ValueError(f"Unsupported binary format (magic={data[:4].hex()}) for {binary_path}")

    return {
        "binary_name": binary_path.name,
        "file_size_bytes": file_size,
        "sha256": sha256,
        **parsed,
    }
