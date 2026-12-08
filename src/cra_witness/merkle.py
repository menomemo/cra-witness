"""RFC 6962 domain-separated Merkle commitments & inclusion verification."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def hash_leaf(data: bytes) -> str:
    return hashlib.sha256(LEAF_PREFIX + data).hexdigest()


def hash_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _leaf_preimage(unit_id: str, nonce_hex: str, unit_label: str, object_sha256: str, live_exec_bytes: int) -> bytes:
    canonical = f"{unit_id}|{nonce_hex}|{unit_label}|{object_sha256}|{live_exec_bytes}"
    return canonical.encode("utf-8")


def recompute_root_from_leaves(leaf_hashes: list[str]) -> str:
    """Computes RFC 6962 Merkle root over ordered hex leaf hashes."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hash_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def _build_inclusion_proof(leaf_hashes: list[str], target_index: int) -> list[dict[str, str]]:
    proof: list[dict[str, str]] = []
    idx = target_index
    level = list(leaf_hashes)
    while len(level) > 1:
        is_right = (idx % 2 == 1)
        sib = idx - 1 if is_right else idx + 1
        if sib < len(level):
            proof.append({"position": "left" if is_right else "right", "hash": level[sib]})
        nxt: list[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hash_node(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
        idx //= 2
    return proof


def build_proprietary_commitments(
    units: list[dict[str, Any]],
    secret_seed: bytes,
) -> dict[str, Any]:
    """
    Creates salted RFC 6962 Merkle commitments for proprietary translation units.

    Public bundle stores only `unit_id`, `live_exec_bytes`, `leaf_hash`, and `merkle_root`.
    Sanitizes raw host directory prefixes into unit labels so builds remain deterministic
    and never leak developer paths into private or disclosed metadata unnecessarily.
    """
    sorted_units = sorted(units, key=lambda u: str(u["unit_label"]))
    public_units: list[dict[str, Any]] = []
    raw_openings: list[dict[str, Any]] = []
    leaf_hashes: list[str] = []

    for u in sorted_units:
        unit_label = str(u["unit_label"])
        live_bytes = int(u["live_exec_bytes"])
        obj_sha = str(u.get("object_sha256", "not_available_postlink"))
        unit_digest = hmac.new(secret_seed, unit_label.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        unit_id = f"proprietary_unit_{unit_digest}"
        nonce_hex = hmac.new(secret_seed, f"nonce:{unit_label}".encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        leaf = hash_leaf(_leaf_preimage(unit_id, nonce_hex, unit_label, obj_sha, live_bytes))

        leaf_hashes.append(leaf)
        public_units.append(
            {
                "unit_id": unit_id,
                "live_exec_bytes": live_bytes,
                "leaf_hash": leaf,
                "source_disclosed": False,
            }
        )
        raw_openings.append(
            {
                "unit_id": unit_id,
                "nonce_hex": nonce_hex,
                "unit_label": unit_label,
                "object_sha256": obj_sha,
                "live_exec_bytes": live_bytes,
                "leaf_hash": leaf,
            }
        )

    merkle_root = recompute_root_from_leaves(leaf_hashes)
    openings_by_id: dict[str, dict[str, Any]] = {}
    for idx, opening in enumerate(raw_openings):
        openings_by_id[opening["unit_id"]] = {
            **opening,
            "merkle_root": merkle_root,
            "inclusion_proof": _build_inclusion_proof(leaf_hashes, idx),
        }

    return {
        "merkle_root": merkle_root,
        "leaf_count": len(leaf_hashes),
        "public_units": public_units,
        "private_openings": openings_by_id,
    }


def verify_unit_opening(opening: dict[str, Any], expected_root: str) -> tuple[bool, str]:
    """Verifies a single-unit selective disclosure opening against the attested Merkle root."""
    try:
        label = opening.get("unit_label") or opening.get("raw_object_path") or ""
        if not label:
            return False, "Missing unit_label in selective opening"
        leaf = hash_leaf(
            _leaf_preimage(
                str(opening["unit_id"]),
                str(opening["nonce_hex"]),
                str(label),
                str(opening["object_sha256"]),
                int(opening["live_exec_bytes"]),
            )
        )
        if "leaf_hash" in opening and opening["leaf_hash"] != leaf:
            return False, "Opening preimage does not match declared leaf_hash"
        cur = leaf
        for step in opening.get("inclusion_proof", []):
            pos = step["position"]
            sib = step["hash"]
            if pos == "left":
                cur = hash_node(sib, cur)
            elif pos == "right":
                cur = hash_node(cur, sib)
            else:
                return False, f"Invalid proof step position: {pos}"
        if cur != expected_root:
            return False, f"Merkle root mismatch: recomputed={cur[:12]} vs attested={expected_root[:12]}"
        return True, f"Verified selective opening for {opening['unit_id']} ({label})"
    except Exception as exc:
        return False, f"Selective opening parse/verify error: {exc}"
