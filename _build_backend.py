"""Zero-dependency reproducible PEP 517 build backend for cra-witness."""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
FIXED_MTIME = 1767225600  # 2026-01-01T00:00:00Z
PKG_NAME = "cra_witness"
DIST_NAME = "cra-witness"
VERSION = "0.3.2"


def _sha256_b64_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _metadata_text(root: Path) -> str:
    readme = (root / "README.md").read_text(encoding="utf-8") if (root / "README.md").exists() else ""
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {DIST_NAME}\n"
        f"Version: {VERSION}\n"
        "Summary: Zero-source firmware build witness, linker-map VEX verifier, and release acceptance gate\n"
        "Home-page: https://github.com/menomemo/cra-witness\n"
        "Author: Alyx\n"
        "License: MIT\n"
        "Project-URL: Homepage, https://github.com/menomemo/cra-witness\n"
        "Project-URL: Repository, https://github.com/menomemo/cra-witness\n"
        "Project-URL: Issues, https://github.com/menomemo/cra-witness/issues\n"
        "Project-URL: Changelog, https://github.com/menomemo/cra-witness/releases\n"
        "Keywords: cyber-resilience-act,sbom,cyclonedx,slsa,in-toto,dsse,sigstore,firmware,embedded,linker-map,acceptance-as-code,mcp\n"
        "Requires-Python: >=3.10\n"
        "Description-Content-Type: text/markdown\n"
        "Classifier: Development Status :: 3 - Alpha\n"
        "Classifier: Intended Audience :: Developers\n"
        "Classifier: License :: OSI Approved :: MIT License\n"
        "Classifier: Programming Language :: Python :: 3\n"
        "Classifier: Programming Language :: Python :: 3.10\n"
        "Classifier: Programming Language :: Python :: 3.11\n"
        "Classifier: Programming Language :: Python :: 3.12\n"
        "Classifier: Programming Language :: Python :: 3.13\n"
        "Classifier: Topic :: Security\n"
        "Classifier: Topic :: Software Development :: Build Tools\n"
        "\n"
        + readme
    )


def _write_dist_info(root: Path) -> dict[str, bytes]:
    dist_info = f"{PKG_NAME}-{VERSION}.dist-info"
    files = {
        f"{dist_info}/METADATA": _metadata_text(root).encode("utf-8"),
        f"{dist_info}/WHEEL": (
            "Wheel-Version: 1.0\n"
            f"Generator: cra-witness-pep517 {VERSION}\n"
            "Root-Is-Purelib: true\n"
            "Tag: py3-none-any\n"
        ).encode("utf-8"),
        f"{dist_info}/entry_points.txt": (
            "[console_scripts]\n"
            "cra-witness = cra_witness.cli:cli_main\n"
            "cra-witness-mcp = cra_witness.mcp_server:main\n"
        ).encode("utf-8"),
        f"{dist_info}/top_level.txt": f"{PKG_NAME}\n".encode("utf-8"),
    }
    lic = root / "LICENSE"
    if lic.exists():
        files[f"{dist_info}/LICENSE"] = lic.read_bytes()
    return files


def get_requires_for_build_wheel(config_settings=None) -> list[str]:
    return []


def get_requires_for_build_sdist(config_settings=None) -> list[str]:
    return []


def prepare_metadata_for_build_wheel(metadata_directory: str, config_settings=None) -> str:
    root = Path.cwd()
    dist_info = f"{PKG_NAME}-{VERSION}.dist-info"
    out_dir = Path(metadata_directory)
    for rel, data in _write_dist_info(root).items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return dist_info


def build_wheel(wheel_directory: str, config_settings=None, metadata_directory=None) -> str:
    root = Path.cwd()
    whl_name = f"{PKG_NAME}-{VERSION}-py3-none-any.whl"
    whl_path = Path(wheel_directory) / whl_name
    whl_path.parent.mkdir(parents=True, exist_ok=True)

    entries: list[tuple[str, bytes]] = []
    src_pkg = root / "src" / PKG_NAME
    for path in sorted(src_pkg.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and not path.name.endswith(".pyc"):
            rel = path.relative_to(root / "src").as_posix()
            entries.append((rel, path.read_bytes()))

    for rel, data in sorted(_write_dist_info(root).items()):
        entries.append((rel, data))

    record_buf = io.StringIO()
    writer = csv.writer(record_buf, lineterminator="\n")
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in entries:
            zi = zipfile.ZipInfo(filename=rel, date_time=FIXED_ZIP_TIME)
            zi.external_attr = (0o644 & 0xFFFF) << 16
            zf.writestr(zi, data)
            writer.writerow([rel, f"sha256={_sha256_b64_nopad(data)}", str(len(data))])

        rec_rel = f"{PKG_NAME}-{VERSION}.dist-info/RECORD"
        writer.writerow([rec_rel, "", ""])
        rec_zi = zipfile.ZipInfo(filename=rec_rel, date_time=FIXED_ZIP_TIME)
        rec_zi.external_attr = (0o644 & 0xFFFF) << 16
        zf.writestr(rec_zi, record_buf.getvalue().encode("utf-8"))

    return whl_name


def build_sdist(sdist_directory: str, config_settings=None) -> str:
    root = Path.cwd()
    sdist_name = f"{PKG_NAME}-{VERSION}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name
    sdist_path.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{PKG_NAME}-{VERSION}"

    include_files = [
        root / "pyproject.toml",
        root / "_build_backend.py",
        root / "LICENSE",
        root / "README.md",
        root / "server.json",
        root / "action.yml",
        root / "Containerfile",
        root / ".well-known" / "agent-card.json",
    ]
    for folder in ("src", "tests", "demo", "examples"):
        base = root / folder
        if base.exists():
            include_files.extend(
                sorted(p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
            )

    pkg_info_bytes = _metadata_text(root).encode("utf-8")

    with open(sdist_path, "wb") as f_out:
        with gzip.GzipFile(filename="", fileobj=f_out, mode="wb", mtime=FIXED_MTIME) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tf:
                pkg_ti = tarfile.TarInfo(name=f"{prefix}/PKG-INFO")
                pkg_ti.size = len(pkg_info_bytes)
                pkg_ti.mtime = FIXED_MTIME
                pkg_ti.mode = 0o644
                pkg_ti.uname = "root"
                pkg_ti.gname = "root"
                tf.addfile(pkg_ti, io.BytesIO(pkg_info_bytes))

                for p in sorted(set(include_files)):
                    if not p.exists():
                        continue
                    rel = f"{prefix}/{p.relative_to(root).as_posix()}"
                    data = p.read_bytes()
                    ti = tarfile.TarInfo(name=rel)
                    ti.size = len(data)
                    ti.mtime = FIXED_MTIME
                    ti.mode = 0o644
                    ti.uname = "root"
                    ti.gname = "root"
                    tf.addfile(ti, io.BytesIO(data))
    return sdist_name
