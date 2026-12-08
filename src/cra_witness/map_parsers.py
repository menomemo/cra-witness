"""Multi-linker map parser supporting GNU ld, LLVM lld, and Apple ld64/ld_prime."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# Output section prefixes considered executable firmware code across ELF/RTOS linkers.
EXEC_OUTPUT_SECTION_PREFIXES = (
    ".text",
    ".iram0.text",
    ".iram0.vectors",
    ".flash.text",
    ".rtc.text",
    ".init",
    ".fini",
    ".plt",
    ".iplt",
    ".isr_vector",
    ".glue_7",
    ".glue_7t",
    ".vfp11_veneer",
    ".v4_bx",
    ".gnu.sgstubs",
)

EXEC_MACHO_TEXT_SECTIONS = {"__text", "__stubs", "__stub_helper", "__objc_stubs"}

_LTO_OPAQUE_RE = re.compile(
    r"(?:^|[\\/(])(?:[^/()]*ltrans\d*\.o|ld-temp\.o|[^/()]*\.lto\.o|lto\.tmp)\)?$",
    re.IGNORECASE,
)


def is_exec_output_section(sec_name: str) -> bool:
    return any(sec_name == p or sec_name.startswith(p + ".") for p in EXEC_OUTPUT_SECTION_PREFIXES)


def is_lto_opaque_object(obj_desc: str) -> bool:
    """Returns True when object identity was erased into an LTO monolithic intermediate (e.g. ltrans*.o or ld-temp.o)."""
    s = obj_desc.strip()
    if not s:
        return False
    return bool(_LTO_OPAQUE_RE.search(s))


def extract_archive_and_member(obj_desc: str) -> tuple[str | None, str | None]:
    """Splits '/path/libfoo.a(bar.o)' -> ('/path/libfoo.a', 'bar.o'), else (None, None)."""
    s = obj_desc.strip()
    m = re.match(r"^(.+\.a)\(([^)]+)\)$", s)
    if m:
        return m.group(1), m.group(2)
    return None, None


def detect_map_format(text: str) -> str:
    if "# Object files:" in text and "# Sections:" in text and "# Symbols:" in text:
        return "apple_ld64"
    if re.search(r"^\s*VMA\s+LMA\s+Size\s+Align\s+Out\s+In\s+Symbol\b", text, re.MULTILINE):
        return "llvm_lld"
    if (
        "Linker script and memory map" in text
        or "Archive member included" in text
        or "Discarded input sections" in text
    ):
        return "gnu_ld"
    raise ValueError("Unrecognized linker map format (expected GNU ld, LLVM lld, or Apple ld64/ld_prime)")


def _sum_lto_bytes(object_exec_bytes: dict[str, int]) -> int:
    return sum(sz for obj, sz in object_exec_bytes.items() if is_lto_opaque_object(obj))


def parse_apple_ld_map(text: str) -> dict[str, Any]:
    """Parses Apple ld64 / ld_prime `-Wl,-map` output cleanly."""
    mode: str | None = None
    object_files: dict[int, str] = {}
    exec_ranges: list[tuple[int, int, str]] = []
    dead_stripped_symbols_count = 0

    obj_re = re.compile(r"^\[\s*(\d+)\]\s+(.+)$")
    sec_re = re.compile(r"^0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+(\S+)\s+(\S+)")
    sym_re = re.compile(r"^0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+\[\s*(\d+)\]\s+(.+)$")

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "# Object files:":
            mode = "objects"
            continue
        if line == "# Sections:":
            mode = "sections"
            continue
        if line == "# Symbols:":
            mode = "symbols"
            continue
        if line == "# Dead Stripped Symbols:":
            mode = "dead_symbols"
            continue
        if line.startswith("#"):
            continue

        if mode == "objects":
            m = obj_re.match(line)
            if m:
                object_files[int(m.group(1))] = m.group(2).strip()
        elif mode == "sections":
            m = sec_re.match(line)
            if m and m.group(3) == "__TEXT" and m.group(4) in EXEC_MACHO_TEXT_SECTIONS:
                start = int(m.group(1), 16)
                size = int(m.group(2), 16)
                exec_ranges.append((start, start + size, m.group(4)))
        elif mode == "dead_symbols" and line:
            dead_stripped_symbols_count += 1

    bytes_by_file_idx: dict[int, int] = {}
    mode = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "# Symbols:":
            mode = "symbols"
            continue
        if line in ("# Object files:", "# Sections:", "# Dead Stripped Symbols:"):
            mode = None
            continue
        if line.startswith("#"):
            continue
        if mode == "symbols" and exec_ranges:
            m = sym_re.match(line)
            if m:
                addr = int(m.group(1), 16)
                size = int(m.group(2), 16)
                fidx = int(m.group(3))
                if any(s <= addr < e for s, e, _ in exec_ranges):
                    bytes_by_file_idx[fidx] = bytes_by_file_idx.get(fidx, 0) + size

    total_exec_bytes = sum(e - s for s, e, _ in exec_ranges)
    object_exec_bytes: dict[str, int] = {}
    referenced_objects: set[str] = set()
    linker_synth_bytes = 0

    for fidx, obj_desc in object_files.items():
        sz = bytes_by_file_idx.get(fidx, 0)
        if fidx == 0 or obj_desc == "linker synthesized":
            linker_synth_bytes += sz
        else:
            referenced_objects.add(obj_desc)
            object_exec_bytes[obj_desc] = object_exec_bytes.get(obj_desc, 0) + sz

    accounted_sym = linker_synth_bytes + sum(object_exec_bytes.values())
    alignment_fill_bytes = max(0, total_exec_bytes - accounted_sym)

    return {
        "linker_format": "apple_ld64",
        "map_total_exec_bytes": total_exec_bytes,
        "object_exec_bytes": object_exec_bytes,
        "referenced_objects": sorted(referenced_objects),
        "discarded_sections": [],
        "discarded_exec_bytes": 0,
        "lto_opaque_bytes": _sum_lto_bytes(object_exec_bytes),
        "linker_synthesized_bytes": linker_synth_bytes,
        "alignment_fill_bytes": alignment_fill_bytes,
        "dead_stripped_symbols_count": dead_stripped_symbols_count,
    }


def parse_gnu_ld_map(text: str) -> dict[str, Any]:
    """
    Parses GNU `ld` map files across Linux, ARM Cortex-M/Zephyr, and ESP-IDF builds.

    Handles:
      - `Archive member included` block (tracks pulled archive members)
      - `Discarded input sections` (1-line and 2-line wrapped `--gc-sections` discards)
      - `Linker script and memory map` (single-line, 2-line wrapped input sections, and `*fill*`)
      - Split execution sections including `.text`, `.init`, `.fini`, `.plt`, `.glue_7*`, `.vfp11_veneer`
      - LTO opaque `*.ltrans*.o` intermediate accounting
    """
    section = "preamble"
    referenced_objects: set[str] = set()
    discarded_sections: list[dict[str, Any]] = []
    object_exec_bytes: dict[str, int] = {}
    output_section_totals: dict[str, int] = {}
    alignment_fill_bytes = 0
    linker_synth_bytes = 0

    active_out_sec: str | None = None
    active_out_exec = False
    pending_out_sec: str | None = None
    pending_input_sec: str | None = None
    pending_discard_sec: str | None = None

    arch_member_re = re.compile(r"^\s*([^\s(]+\.a\([^)]+\))(?:\s+(.+))?$")
    out_header_same_line_re = re.compile(r"^([.\w-]+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\b")
    out_header_name_only_re = re.compile(r"^([.\w-]+)\s*$")
    cont_addr_size_re = re.compile(r"^\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)(?:\s+(.*))?$")
    input_row_re = re.compile(r"^\s+(\S+)\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)(?:\s+(.*))?$")
    sec_name_only_re = re.compile(r"^\s+(\.\S+)\s*$")

    for raw_line in text.splitlines():
        stripped = raw_line.strip()

        if stripped.startswith("Archive member included"):
            section = "archive_included"
            continue
        if stripped == "Discarded input sections":
            section = "discarded"
            pending_discard_sec = None
            continue
        if stripped == "Memory Configuration":
            section = "memory_config"
            continue
        if stripped == "Linker script and memory map":
            section = "memory_map"
            active_out_sec = None
            active_out_exec = False
            pending_out_sec = None
            pending_input_sec = None
            continue
        if stripped == "Cross Reference Table":
            section = "xref"
            continue

        if not stripped or stripped.startswith("LOAD ") or stripped.startswith("START GROUP") or stripped.startswith("END GROUP"):
            continue

        if section == "archive_included":
            m_am = arch_member_re.match(raw_line)
            if m_am:
                referenced_objects.add(m_am.group(1).strip())
            continue

        if section == "discarded":
            m_in = input_row_re.match(raw_line)
            if m_in:
                sec_name, _addr_h, sz_h, rest = m_in.groups()
                obj = (rest or "").strip()
                sz = int(sz_h, 16)
                if obj:
                    referenced_objects.add(obj)
                discarded_sections.append({"section": sec_name, "size_bytes": sz, "object": obj})
                pending_discard_sec = None
                continue
            if pending_discard_sec:
                m_cont = cont_addr_size_re.match(raw_line)
                if m_cont:
                    _addr_h, sz_h, rest = m_cont.groups()
                    obj = (rest or "").strip()
                    sz = int(sz_h, 16)
                    if obj:
                        referenced_objects.add(obj)
                    discarded_sections.append({"section": pending_discard_sec, "size_bytes": sz, "object": obj})
                pending_discard_sec = None
                continue
            m_sn = sec_name_only_re.match(raw_line)
            if m_sn:
                pending_discard_sec = m_sn.group(1)
            continue

        if section != "memory_map":
            continue

        if raw_line and not raw_line[0].isspace():
            pending_input_sec = None
            m_out = out_header_same_line_re.match(raw_line)
            if m_out:
                active_out_sec = m_out.group(1)
                sec_size = int(m_out.group(3), 16)
                active_out_exec = is_exec_output_section(active_out_sec)
                if active_out_exec:
                    output_section_totals[active_out_sec] = sec_size
                pending_out_sec = None
                continue
            m_out_only = out_header_name_only_re.match(raw_line)
            if m_out_only:
                pending_out_sec = m_out_only.group(1)
                active_out_sec = pending_out_sec
                active_out_exec = is_exec_output_section(active_out_sec)
            continue

        if pending_out_sec is not None:
            m_cont = cont_addr_size_re.match(raw_line)
            if m_cont:
                sec_size = int(m_cont.group(2), 16)
                if is_exec_output_section(pending_out_sec):
                    output_section_totals[pending_out_sec] = sec_size
                pending_out_sec = None
                continue
            pending_out_sec = None

        if not active_out_exec:
            pending_input_sec = None
            continue

        if pending_input_sec is not None:
            m_cont = cont_addr_size_re.match(raw_line)
            if m_cont:
                sz = int(m_cont.group(2), 16)
                obj = (m_cont.group(3) or "").strip()
                if pending_input_sec == "*fill*":
                    alignment_fill_bytes += sz
                elif sz > 0:
                    if not obj or obj.startswith("linker"):
                        linker_synth_bytes += sz
                    else:
                        referenced_objects.add(obj)
                        object_exec_bytes[obj] = object_exec_bytes.get(obj, 0) + sz
                elif obj:
                    referenced_objects.add(obj)
                pending_input_sec = None
                continue
            pending_input_sec = None

        m_row = input_row_re.match(raw_line)
        if m_row:
            in_sec, _addr_h, sz_h, rest = m_row.groups()
            sz = int(sz_h, 16)
            obj = (rest or "").strip()
            if in_sec == "*fill*":
                alignment_fill_bytes += sz
            elif in_sec.startswith("*("):
                pass
            elif sz > 0:
                if not obj or obj.startswith("linker"):
                    linker_synth_bytes += sz
                else:
                    referenced_objects.add(obj)
                    object_exec_bytes[obj] = object_exec_bytes.get(obj, 0) + sz
            elif obj:
                referenced_objects.add(obj)
            continue

        m_sec_only = sec_name_only_re.match(raw_line)
        if m_sec_only:
            pending_input_sec = m_sec_only.group(1)

    total_exec_bytes = sum(output_section_totals.values())
    summed_items = sum(object_exec_bytes.values()) + alignment_fill_bytes + linker_synth_bytes
    if total_exec_bytes == 0 and summed_items > 0:
        total_exec_bytes = summed_items

    discarded_exec_bytes = sum(
        int(d["size_bytes"])
        for d in discarded_sections
        if int(d["size_bytes"]) > 0 and is_exec_output_section(str(d["section"]))
    )

    return {
        "linker_format": "gnu_ld",
        "map_total_exec_bytes": total_exec_bytes,
        "output_sections": output_section_totals,
        "object_exec_bytes": object_exec_bytes,
        "referenced_objects": sorted(referenced_objects),
        "discarded_sections": discarded_sections,
        "discarded_exec_bytes": discarded_exec_bytes,
        "lto_opaque_bytes": _sum_lto_bytes(object_exec_bytes),
        "linker_synthesized_bytes": linker_synth_bytes,
        "alignment_fill_bytes": alignment_fill_bytes,
        "dead_stripped_symbols_count": sum(1 for d in discarded_sections if int(d["size_bytes"]) > 0),
    }


def parse_llvm_lld_map(text: str) -> dict[str, Any]:
    """
    Parses LLVM `lld` (`ld.lld -Map=<file>` or `-Wl,-Map=<file>`) tabular map:
        VMA  LMA  Size  Align  Out  In  Symbol
    Handles `<internal>`, `path/obj.o:(.text+0x14)`, archive members `libfoo.a(bar.o):(.text.*)`,
    ARM64 `$x` mapping symbol rows (without double-counting), and ThinLTO `ld-temp.o`.
    """
    lines = text.splitlines()
    hdr_idx = -1
    col_out = col_in = col_sym = 0
    for idx, ln in enumerate(lines):
        if re.search(r"^\s*VMA\s+LMA\s+Size\s+Align\s+Out\s+In\s+Symbol\b", ln):
            hdr_idx = idx
            col_out = ln.index("Out")
            col_in = ln.index("In")
            col_sym = ln.index("Symbol")
            break

    if hdr_idx == -1:
        raise ValueError("Missing VMA/LMA/Size/Align/Out/In/Symbol header in lld map")

    row_prefix_re = re.compile(r"^\s*([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+(\d+)\s+")

    active_out_sec: str | None = None
    active_out_exec = False
    output_section_totals: dict[str, int] = {}
    object_exec_bytes: dict[str, int] = {}
    referenced_objects: set[str] = set()
    linker_synth_bytes = 0
    in_exec_sum = 0

    for raw_line in lines[hdr_idx + 1 :]:
        if not raw_line.strip():
            continue
        m = row_prefix_re.match(raw_line)
        if not m:
            continue
        sz = int(m.group(3), 16)
        prefix_end = m.end()

        pos = prefix_end
        while pos < len(raw_line) and raw_line[pos] == " ":
            pos += 1
        if pos >= len(raw_line):
            continue
        payload = raw_line[pos:].strip()

        is_in_syntax = ":(" in payload or payload.startswith("<internal>")
        if pos < col_in - 2 and not is_in_syntax:
            active_out_sec = payload.split()[0]
            active_out_exec = is_exec_output_section(active_out_sec)
            if active_out_exec:
                output_section_totals[active_out_sec] = sz
        elif (pos < col_sym - 2 or is_in_syntax) and active_out_exec:
            in_token = payload
            in_exec_sum += sz
            if in_token.startswith("<internal>") or in_token.startswith("linker"):
                linker_synth_bytes += sz
            else:
                m_in = re.match(r"^(.+?):\(([^)]*)\)$", in_token)
                obj_desc = m_in.group(1).strip() if m_in else in_token
                referenced_objects.add(obj_desc)
                if sz > 0:
                    object_exec_bytes[obj_desc] = object_exec_bytes.get(obj_desc, 0) + sz
        else:
            # Symbol row (including ELF `$x`, `$d`, or function symbol names) — never double-count
            continue

    total_exec_bytes = sum(output_section_totals.values())
    alignment_fill_bytes = max(0, total_exec_bytes - in_exec_sum)

    return {
        "linker_format": "llvm_lld",
        "map_total_exec_bytes": total_exec_bytes,
        "output_sections": output_section_totals,
        "object_exec_bytes": object_exec_bytes,
        "referenced_objects": sorted(referenced_objects),
        "discarded_sections": [],
        "discarded_exec_bytes": 0,
        "lto_opaque_bytes": _sum_lto_bytes(object_exec_bytes),
        "linker_synthesized_bytes": linker_synth_bytes,
        "alignment_fill_bytes": alignment_fill_bytes,
        "dead_stripped_symbols_count": 0,
    }


def parse_linker_map(map_path: Path) -> dict[str, Any]:
    """Auto-detects GNU ld, LLVM lld, or Apple ld64 map format and returns normalized accounting."""
    text = map_path.read_text(encoding="utf-8", errors="ignore")
    fmt = detect_map_format(text)
    if fmt == "apple_ld64":
        return parse_apple_ld_map(text)
    if fmt == "llvm_lld":
        return parse_llvm_lld_map(text)
    return parse_gnu_ld_map(text)
