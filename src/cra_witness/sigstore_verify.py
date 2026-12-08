"""Cryptographic Sigstore Bundle v0.3 verification (Fulcio X.509 OIDs + Rekor RFC 6962 proofs)."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto_dsse import OPENSSL_BIN, verify_dsse

# DER prefix for OID 1.3.6.1.4.1.57264.1 (Fulcio)
FULCIO_OID_DER_PREFIX = bytes([0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xBF, 0x30, 0x01])

FULCIO_SUBIDS: dict[int, str] = {
    1: "oidc_issuer_v1",
    2: "workflow_trigger",
    3: "commit_sha",
    4: "workflow_name",
    5: "repository",
    6: "workflow_ref",
    8: "oidc_issuer",
    9: "build_signer_uri",
    11: "runner_environment",
    12: "source_repository_uri",
    14: "source_repository_ref",
}


def _read_der_len(buf: bytes, pos: int) -> tuple[int, int]:
    b = buf[pos]
    pos += 1
    if (b & 0x80) == 0:
        return b, pos
    n = b & 0x7F
    if n == 0 or pos + n > len(buf):
        raise ValueError("Invalid DER length")
    val = int.from_bytes(buf[pos : pos + n], "big")
    return val, pos + n


def extract_fulcio_oids_from_der(cert_der: bytes) -> dict[str, str]:
    """Extracts Fulcio `1.3.6.1.4.1.57264.1.*` string extensions directly from X.509 DER bytes."""
    found: dict[str, str] = {}
    i = 0
    prefix_tag = b"\x06"
    while i < len(cert_der) - len(FULCIO_OID_DER_PREFIX) - 3:
        idx = cert_der.find(FULCIO_OID_DER_PREFIX, i)
        if idx == -1:
            break
        if idx >= 2 and cert_der[idx - 2 : idx - 1] == prefix_tag:
            oid_len = cert_der[idx - 1]
            if oid_len == len(FULCIO_OID_DER_PREFIX) + 1:
                subid = cert_der[idx + len(FULCIO_OID_DER_PREFIX)]
                field = FULCIO_SUBIDS.get(subid)
                pos = idx + oid_len
                # Skip optional BOOLEAN critical flag (0x01 0x01 0xff)
                if pos + 3 <= len(cert_der) and cert_der[pos] == 0x01 and cert_der[pos + 1] == 0x01:
                    pos += 3
                if pos < len(cert_der) and cert_der[pos] == 0x04:  # OCTET STRING extnValue
                    ext_len, vpos = _read_der_len(cert_der, pos + 1)
                    ext_val = cert_der[vpos : vpos + ext_len]
                    # Unwrap inner DER UTF8String (0x0C) or IA5String (0x16) if present
                    if len(ext_val) >= 2 and ext_val[0] in (0x0C, 0x16, 0x13):
                        inner_len, ipos = _read_der_len(ext_val, 1)
                        if ipos + inner_len <= len(ext_val):
                            text = ext_val[ipos : ipos + inner_len].decode("utf-8", errors="replace")
                        else:
                            text = ext_val.decode("utf-8", errors="replace")
                    else:
                        text = ext_val.decode("utf-8", errors="replace")
                    if field:
                        found[field] = text
        i = idx + len(FULCIO_OID_DER_PREFIX)
    # Prefer v2 issuer (.1.8) over deprecated v1 (.1.1)
    if "oidc_issuer" not in found and "oidc_issuer_v1" in found:
        found["oidc_issuer"] = found["oidc_issuer_v1"]
    return found


def rfc6962_leaf_hash(entry_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_rekor_inclusion_proof(
    entry_bytes: bytes,
    log_index: int,
    tree_size: int,
    audit_hashes_b64: list[str],
    expected_root_b64: str,
) -> tuple[bool, str]:
    """Verifies RFC 6962 / Trillian Merkle inclusion proof against expected tree root."""
    try:
        if tree_size <= 0 or log_index < 0 or log_index >= tree_size:
            return False, f"Invalid Rekor tree bounds: index={log_index}, size={tree_size}"
        audit_hashes = [base64.b64decode(h) for h in audit_hashes_b64]
        expected_root = base64.b64decode(expected_root_b64)
        cur = rfc6962_leaf_hash(entry_bytes)

        if tree_size == 1 and log_index == 0 and not audit_hashes:
            ok = cur == expected_root
            return ok, "Verified Rekor singleton tree root" if ok else "Rekor singleton root mismatch"

        # Standard RFC 6962 / Trillian inclusion proof walk
        fn = log_index
        sn = tree_size - 1
        r = 0
        for p in audit_hashes:
            if sn == 0:
                return False, "Rekor inclusion proof has extra unused hashes"
            if (fn & 1) == 1 or fn == sn:
                cur = rfc6962_node_hash(p, cur)
                while fn != 0 and (fn & 1) == 0:
                    fn >>= 1
                    sn >>= 1
            else:
                cur = rfc6962_node_hash(cur, p)
            fn >>= 1
            sn >>= 1
            r += 1

        if sn != 0 or r != len(audit_hashes):
            return False, "Rekor inclusion proof incomplete for tree_size"
        if cur != expected_root:
            return False, f"Rekor Merkle root mismatch: computed={cur.hex()[:12]} != expected={expected_root.hex()[:12]}"
        return True, f"Rekor RFC 6962 inclusionProof verified (index={log_index}, size={tree_size})"
    except Exception as exc:
        return False, f"Rekor inclusionProof parse error: {exc}"


def _parse_openssl_date(line: str) -> datetime:
    raw = line.split("=", 1)[1].strip()
    return datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def verify_sigstore_bundle(
    sigstore_bundle: dict[str, Any],
    fulcio_ca_pem: Path,
    rekor_pub_pem: Path | None = None,
) -> dict[str, Any]:
    """
    Verifies a Sigstore v0.3 DSSE bundle cryptographically:
      1. X.509 chain against `fulcio_ca_pem` + validity at `integratedTime`
      2. Leaf certificate Fulcio OIDs (`1.3.6.1.4.1.57264.1.*`)
      3. DSSE signature verified with the leaf certificate's public key
      4. Rekor `tlogEntries[0].inclusionProof` (RFC 6962 Merkle path) & optional SET signature
    """
    errors: list[str] = []
    media = sigstore_bundle.get("mediaType", "")
    if "sigstore.bundle" not in media:
        return {"ok": False, "errors": [f"Unsupported Sigstore mediaType: {media}"]}

    vm = sigstore_bundle.get("verificationMaterial", {})
    cert_b64 = vm.get("certificate", {}).get("rawBytes")
    dsse_env = sigstore_bundle.get("dsseEnvelope")
    if not cert_b64 or not dsse_env:
        return {"ok": False, "errors": ["Missing verificationMaterial.certificate or dsseEnvelope"]}

    try:
        cert_der = base64.b64decode(cert_b64)
    except Exception as exc:
        return {"ok": False, "errors": [f"Invalid base64 leaf certificate: {exc}"]}

    oids = extract_fulcio_oids_from_der(cert_der)
    tlog_entries = vm.get("tlogEntries", [])
    integrated_ts: int | None = None
    if tlog_entries:
        try:
            integrated_ts = int(tlog_entries[0]["integratedTime"])
        except Exception:
            integrated_ts = None

    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f_der, \
         tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f_cert, \
         tempfile.NamedTemporaryFile(suffix=".pub.pem", delete=False) as f_pub:
        f_der.write(cert_der)
        der_p, cert_p, pub_p = Path(f_der.name), Path(f_cert.name), Path(f_pub.name)

    try:
        subprocess.run(
            [OPENSSL_BIN, "x509", "-inform", "DER", "-in", str(der_p), "-out", str(cert_p)],
            check=True,
            capture_output=True,
        )
        pub_res = subprocess.run(
            [OPENSSL_BIN, "x509", "-in", str(cert_p), "-pubkey", "-noout"],
            check=True,
            capture_output=True,
        )
        pub_p.write_bytes(pub_res.stdout)

        dates_res = subprocess.run(
            [OPENSSL_BIN, "x509", "-in", str(cert_p), "-startdate", "-enddate", "-noout"],
            check=True,
            capture_output=True,
            text=True,
        )
        lines = [ln.strip() for ln in dates_res.stdout.splitlines() if "=" in ln]
        nb = _parse_openssl_date(lines[0])
        na = _parse_openssl_date(lines[1])
        check_ts = integrated_ts if integrated_ts is not None else int(nb.timestamp())

        verify_cmd = [OPENSSL_BIN, "verify", "-attime", str(check_ts), "-CAfile", str(fulcio_ca_pem), str(cert_p)]
        chain_res = subprocess.run(verify_cmd, capture_output=True, text=True)
        if chain_res.returncode != 0:
            errors.append(f"Fulcio CA chain verify failed: {chain_res.stderr.strip() or chain_res.stdout.strip()}")

        check_dt = datetime.fromtimestamp(check_ts, tz=timezone.utc)
        if not (nb <= check_dt <= na):
            errors.append(f"Fulcio cert expired/not yet valid at integratedTime={check_ts}")

        dsse_ok, stmt, dsse_msg = verify_dsse(dsse_env, pub_p)
        if not dsse_ok or stmt is None:
            errors.append(f"Leaf-cert DSSE signature invalid: {dsse_msg}")
    except Exception as exc:
        return {"ok": False, "errors": [f"OpenSSL X.509 verification failed: {exc}"]}
    finally:
        der_p.unlink(missing_ok=True)
        cert_p.unlink(missing_ok=True)
        pub_p.unlink(missing_ok=True)

    rekor_verified = False
    rekor_msg = "No tlogEntries present"
    if tlog_entries:
        entry = tlog_entries[0]
        proof = entry.get("inclusionProof", {})
        body_b64 = entry.get("canonicalizedBody")
        if body_b64:
            entry_bytes = base64.b64decode(body_b64)
        else:
            # Canonical hashedrekord-like payload representation binding DSSE payload SHA256
            entry_bytes = json.dumps(
                {
                    "kindVersion": entry.get("kindVersion", {}),
                    "integratedTime": str(entry.get("integratedTime", "")),
                    "payloadHash": hashlib.sha256(base64.b64decode(dsse_env["payload"])).hexdigest(),
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")

        if proof:
            rk_ok, rekor_msg = verify_rekor_inclusion_proof(
                entry_bytes=entry_bytes,
                log_index=int(proof.get("logIndex", entry.get("logIndex", -1))),
                tree_size=int(proof.get("treeSize", 0)),
                audit_hashes_b64=list(proof.get("hashes", [])),
                expected_root_b64=str(proof.get("rootHash", "")),
            )
            if not rk_ok:
                errors.append(rekor_msg)
            else:
                rekor_verified = True
        else:
            errors.append("Missing inclusionProof in Rekor tlogEntry")

        set_b64 = entry.get("inclusionPromise", {}).get("signedEntryTimestamp")
        if rekor_pub_pem is not None and set_b64:
            set_payload = json.dumps(
                {
                    "body": body_b64 or base64.b64encode(entry_bytes).decode("ascii"),
                    "integratedTime": int(entry["integratedTime"]),
                    "logID": base64.b64decode(entry["logId"]["keyId"]).hex(),
                    "logIndex": int(entry["logIndex"]),
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            with tempfile.NamedTemporaryFile(delete=False) as fp, tempfile.NamedTemporaryFile(delete=False) as fs:
                fp.write(set_payload)
                fs.write(base64.b64decode(set_b64))
                fp_p, fs_p = Path(fp.name), Path(fs.name)
            try:
                sres = subprocess.run(
                    [OPENSSL_BIN, "dgst", "-sha256", "-verify", str(rekor_pub_pem), "-signature", str(fs_p), str(fp_p)],
                    capture_output=True,
                    text=True,
                )
                if sres.returncode != 0:
                    errors.append(f"Rekor SET signature invalid: {sres.stderr.strip() or sres.stdout.strip()}")
            finally:
                fp_p.unlink(missing_ok=True)
                fs_p.unlink(missing_ok=True)

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "statement": stmt if len(errors) == 0 else None,
        "fulcio_oids": oids,
        "rekor_verified": rekor_verified,
        "rekor_detail": rekor_msg,
        "integrated_time": integrated_ts,
    }
