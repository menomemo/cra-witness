"""DSSE v1 Pre-Authentication Encoding and ECDSA P-256 signing/verification via OpenSSL."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"


def resolve_openssl_bin() -> str:
    for candidate in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"):
        if Path(candidate).exists():
            return candidate
    return "openssl"


OPENSSL_BIN = resolve_openssl_bin()


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Official DSSE Pre-Authentication Encoding: 'DSSEv1 <len(type)> <type> <len(body)> <body>'."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def generate_ecdsa_p256_keypair(priv_pem: Path, pub_pem: Path) -> str:
    """Generates an ECDSA P-256 PEM keypair and returns its SPKI SHA-256 fingerprint."""
    priv_pem.parent.mkdir(parents=True, exist_ok=True)
    pub_pem.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [OPENSSL_BIN, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv_pem)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [OPENSSL_BIN, "ec", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)],
        check=True,
        capture_output=True,
    )
    return public_key_fingerprint(pub_pem)


def public_key_fingerprint(pub_pem: Path) -> str:
    """Computes `sha256:<hex>` fingerprint over DER-encoded SubjectPublicKeyInfo."""
    res = subprocess.run(
        [OPENSSL_BIN, "pkey", "-pubin", "-in", str(pub_pem), "-outform", "DER"],
        check=True,
        capture_output=True,
    )
    return f"sha256:{hashlib.sha256(res.stdout).hexdigest()}"


def sign_dsse(statement: dict[str, Any], priv_pem: Path, key_id: str) -> dict[str, Any]:
    """Signs an in-toto Statement dict in a DSSE v1 envelope using ECDSA P-256."""
    payload_bytes = json.dumps(statement, separators=(",", ":"), sort_keys=True).encode("utf-8")
    pae_bytes = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(pae_bytes)
        pae_path = Path(tf.name)
    try:
        res = subprocess.run(
            [OPENSSL_BIN, "dgst", "-sha256", "-sign", str(priv_pem), str(pae_path)],
            check=True,
            capture_output=True,
        )
        sig_b64 = base64.b64encode(res.stdout).decode("ascii")
    finally:
        pae_path.unlink(missing_ok=True)

    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": key_id, "sig": sig_b64}],
    }


def verify_dsse(envelope: dict[str, Any], pub_pem: Path) -> tuple[bool, dict[str, Any] | None, str]:
    """Verifies a DSSE v1 envelope against `pub_pem` and returns the decoded JSON statement."""
    try:
        pt = envelope["payloadType"]
        payload_bytes = base64.b64decode(envelope["payload"])
        sigs = envelope.get("signatures", [])
        if not sigs:
            return False, None, "No signatures in DSSE envelope"
        sig_bytes = base64.b64decode(sigs[0]["sig"])
        pae_bytes = dsse_pae(pt, payload_bytes)

        with tempfile.NamedTemporaryFile(delete=False) as f_pae, tempfile.NamedTemporaryFile(delete=False) as f_sig:
            f_pae.write(pae_bytes)
            f_sig.write(sig_bytes)
            pae_p, sig_p = Path(f_pae.name), Path(f_sig.name)
        try:
            res = subprocess.run(
                [OPENSSL_BIN, "dgst", "-sha256", "-verify", str(pub_pem), "-signature", str(sig_p), str(pae_p)],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                return False, None, f"ECDSA signature invalid: {res.stderr.strip() or res.stdout.strip()}"
        finally:
            pae_p.unlink(missing_ok=True)
            sig_p.unlink(missing_ok=True)

        statement = json.loads(payload_bytes.decode("utf-8"))
        return True, statement, "DSSE ECDSA-P256 verified"
    except Exception as exc:
        return False, None, f"DSSE parse/verify error: {exc}"
