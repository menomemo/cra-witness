"""cra-witness: Zero-source firmware build witness & confidential supply-chain attestation."""

from __future__ import annotations

from ._version import __version__
from .acceptance import evaluate_release_policy, render_acceptance_markdown
from .attestor import attest_artifacts, wrap_link_command
from .binary_inspect import inspect_binary_executable_bytes
from .crypto_dsse import (
    generate_ecdsa_p256_keypair,
    public_key_fingerprint,
    sign_dsse,
    verify_dsse,
)
from .map_parsers import parse_linker_map
from .merkle import (
    build_proprietary_commitments,
    recompute_root_from_leaves,
    verify_unit_opening,
)
from .quickstart_demo import run_quickstart_demo
from .sigstore_verify import verify_sigstore_bundle
from .verifier import evaluate_cve_vex, verify_bundle

__all__ = [
    "__version__",
    "attest_artifacts",
    "wrap_link_command",
    "inspect_binary_executable_bytes",
    "generate_ecdsa_p256_keypair",
    "public_key_fingerprint",
    "sign_dsse",
    "verify_dsse",
    "verify_sigstore_bundle",
    "parse_linker_map",
    "build_proprietary_commitments",
    "recompute_root_from_leaves",
    "verify_unit_opening",
    "verify_bundle",
    "evaluate_cve_vex",
    "evaluate_release_policy",
    "render_acceptance_markdown",
    "run_quickstart_demo",
]
