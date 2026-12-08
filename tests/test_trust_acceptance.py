"""Executable v0.4 Trust Acceptance Tests (TA-01 .. TA-07) for Sigstore, OIDC claims, and LTO bounds."""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from cra_witness.attestor import attest_artifacts  # noqa: E402
from cra_witness.crypto_dsse import OPENSSL_BIN, dsse_pae, generate_ecdsa_p256_keypair  # noqa: E402
from cra_witness.sigstore_verify import rfc6962_leaf_hash, rfc6962_node_hash  # noqa: E402
from cra_witness.verifier import verify_bundle  # noqa: E402
from tests.elf_build_harness import build_zephyr_arm_fixture  # noqa: E402


def _make_fulcio_rekor_fixture(
    work: Path,
    dsse_envelope: dict,
    *,
    repo: str = "acme-odm/firmware-gateway",
    workflow_ref: str = "acme-odm/firmware-gateway/.github/workflows/release.yml@refs/tags/v1.0.0",
    issuer: str = "https://token.actions.githubusercontent.com",
    runner_env: str = "github-hosted",
    commit_sha: str = "deadbeef00112233445566778899aabbccddeeff",
    integrated_delta_sec: int = 120,
    cert_valid_seconds: int = 600,
    tamper_rekor: bool = False,
) -> dict[str, Path | dict]:
    """Builds an offline cryptographically valid X.509 Fulcio CA -> leaf + Rekor RFC 6962 v0.3 Sigstore bundle."""
    work.mkdir(parents=True, exist_ok=True)
    ca_priv = work / "fulcio_ca_priv.pem"
    ca_cert = work / "fulcio_ca.pem"
    leaf_priv = work / "leaf_priv.pem"
    leaf_pub = work / "leaf_pub.pem"
    leaf_csr = work / "leaf.csr"
    leaf_cert = work / "leaf.pem"
    rekor_priv = work / "rekor_priv.pem"
    rekor_pub = work / "rekor_pub.pem"

    # Root Fulcio CA
    subprocess.run(
        [OPENSSL_BIN, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_priv)],
        check=True, capture_output=True,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-x509", "-new", "-key", str(ca_priv), "-sha256", "-days", "365",
            "-subj", "/CN=Test Fulcio Root CA", "-out", str(ca_cert),
        ],
        check=True, capture_output=True,
    )

    # Ephemeral leaf key + certificate with Fulcio 1.3.6.1.4.1.57264.1.* ASN1 extensions
    generate_ecdsa_p256_keypair(leaf_priv, leaf_pub)
    generate_ecdsa_p256_keypair(rekor_priv, rekor_pub)

    # Re-sign DSSE statement using the Fulcio ephemeral leaf private key
    pae = dsse_pae(dsse_envelope["payloadType"], base64.b64decode(dsse_envelope["payload"]))
    sig_bin = work / "leaf_sig.bin"
    subprocess.run(
        [OPENSSL_BIN, "dgst", "-sha256", "-sign", str(leaf_priv), "-out", str(sig_bin)],
        input=pae, check=True, capture_output=True,
    )
    signed_env = {
        "payloadType": dsse_envelope["payloadType"],
        "payload": dsse_envelope["payload"],
        "signatures": [{"keyid": "", "sig": base64.b64encode(sig_bin.read_bytes()).decode("ascii")}],
    }

    now = datetime.now(timezone.utc)
    # Use a backdated start of `-60s` so openssl `-days 1` covers `now + integrated_delta_sec`, OR explicit ASN1/dates via `-startdate`/`-enddate`
    not_before = (now - timedelta(seconds=60)).strftime("%y%m%d%H%M%SZ")
    not_after = (now + timedelta(seconds=cert_valid_seconds)).strftime("%y%m%d%H%M%SZ")

    ext_cfg = work / "fulcio_ext.cnf"
    ext_cfg.write_text(
        "\n".join([
            "[v3_fulcio]",
            "basicConstraints = CA:FALSE",
            "keyUsage = digitalSignature",
            "extendedKeyUsage = codeSigning",
            f"1.3.6.1.4.1.57264.1.1 = ASN1:UTF8String:{issuer}",
            "1.3.6.1.4.1.57264.1.2 = ASN1:UTF8String:push",
            f"1.3.6.1.4.1.57264.1.3 = ASN1:UTF8String:{commit_sha}",
            "1.3.6.1.4.1.57264.1.4 = ASN1:UTF8String:firmware-release",
            f"1.3.6.1.4.1.57264.1.5 = ASN1:UTF8String:{repo}",
            f"1.3.6.1.4.1.57264.1.6 = ASN1:UTF8String:{workflow_ref}",
            f"1.3.6.1.4.1.57264.1.8 = ASN1:UTF8String:{issuer}",
            f"1.3.6.1.4.1.57264.1.9 = ASN1:UTF8String:https://github.com/{workflow_ref}",
            f"1.3.6.1.4.1.57264.1.11 = ASN1:UTF8String:{runner_env}",
            f"1.3.6.1.4.1.57264.1.12 = ASN1:UTF8String:https://github.com/{repo}",
            "1.3.6.1.4.1.57264.1.14 = ASN1:UTF8String:refs/tags/v1.0.0",
        ]),
        encoding="utf-8",
    )
    subprocess.run(
        [OPENSSL_BIN, "req", "-new", "-key", str(leaf_priv), "-subj", "/CN=sigstore-leaf", "-out", str(leaf_csr)],
        check=True, capture_output=True,
    )
    # Sign leaf via `openssl x509 -req` (use `-days 1` then inspect actual cert, or CA index with -startdate/-enddate if short expiry needed)
    if cert_valid_seconds < 86400:
        # Use mini OpenSSL CA config so exact `-startdate`/`-enddate` timestamps control expired/stale tests accurately
        ca_dir = work / "ca_db"
        ca_dir.mkdir(exist_ok=True)
        (ca_dir / "index.txt").write_text("", encoding="utf-8")
        (ca_dir / "serial").write_text("01\n", encoding="utf-8")
        ca_cnf = work / "ca.cnf"
        ca_cnf.write_text(
            "\n".join([
                "[ca]",
                "default_ca = CA_default",
                "[CA_default]",
                f"dir = {ca_dir}",
                f"database = {ca_dir}/index.txt",
                f"new_certs_dir = {ca_dir}",
                f"serial = {ca_dir}/serial",
                f"certificate = {ca_cert}",
                f"private_key = {ca_priv}",
                "default_md = sha256",
                "policy = policy_any",
                "unique_subject = no",
                "[policy_any]",
                "commonName = supplied",
            ]),
            encoding="utf-8",
        )
        subprocess.run(
            [
                OPENSSL_BIN, "ca", "-batch", "-config", str(ca_cnf),
                "-startdate", not_before, "-enddate", not_after,
                "-extfile", str(ext_cfg), "-extensions", "v3_fulcio",
                "-in", str(leaf_csr), "-out", str(leaf_cert),
            ],
            check=True, capture_output=True,
        )
    else:
        subprocess.run(
            [
                OPENSSL_BIN, "x509", "-req", "-in", str(leaf_csr), "-CA", str(ca_cert), "-CAkey", str(ca_priv),
                "-CAcreateserial", "-days", "1", "-extfile", str(ext_cfg), "-extensions", "v3_fulcio",
                "-out", str(leaf_cert),
            ],
            check=True, capture_output=True,
        )

    der_out = subprocess.check_output([OPENSSL_BIN, "x509", "-in", str(leaf_cert), "-outform", "DER"])

    # Build canonical RFC 6962 2-leaf Rekor tree + SignedEntryTimestamp
    integrated_ts = int(now.timestamp()) + integrated_delta_sec
    log_id = hashlib.sha256(b"test-rekor-log-v1").digest()
    canonical_entry = json.dumps({"kind": "dsse", "apiVersion": "0.0.1", "spec": signed_env}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sibling_hash = hashlib.sha256(b"\x00sibling-log-entry").digest()
    leaf_h = rfc6962_leaf_hash(canonical_entry)
    root_h = rfc6962_node_hash(leaf_h, sibling_hash)
    if tamper_rekor:
        root_h = bytes([root_h[0] ^ 0xFF]) + root_h[1:]

    set_payload = json.dumps(
        {
            "body": base64.b64encode(canonical_entry).decode("ascii"),
            "integratedTime": integrated_ts,
            "logID": log_id.hex(),
            "logIndex": 0,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    set_sig_bin = work / "rekor_set.bin"
    subprocess.run(
        [OPENSSL_BIN, "dgst", "-sha256", "-sign", str(rekor_priv), "-out", str(set_sig_bin)],
        input=set_payload, check=True, capture_output=True,
    )

    sigstore_bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": base64.b64encode(der_out).decode("ascii")},
            "tlogEntries": [
                {
                    "logIndex": "0",
                    "logId": {"keyId": base64.b64encode(log_id).decode("ascii")},
                    "integratedTime": str(integrated_ts),
                    "canonicalizedBody": base64.b64encode(canonical_entry).decode("ascii"),
                    "inclusionProof": {
                        "logIndex": "0",
                        "treeSize": "2",
                        "rootHash": base64.b64encode(root_h).decode("ascii"),
                        "hashes": [base64.b64encode(sibling_hash).decode("ascii")],
                    },
                    "inclusionPromise": {
                        "signedEntryTimestamp": base64.b64encode(set_sig_bin.read_bytes()).decode("ascii")
                    },
                }
            ],
        },
        "dsseEnvelope": signed_env,
    }

    return {
        "sigstore_bundle": sigstore_bundle,
        "fulcio_ca_pem": ca_cert,
        "rekor_pub_pem": rekor_pub,
        "leaf_pub_pem": leaf_pub,
    }


class TestTrustModelAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cra_witness_ta_"))
        self.priv = self.tmp / "odm_priv.pem"
        self.pub = self.tmp / "odm_pub.pem"
        generate_ecdsa_p256_keypair(self.priv, self.pub)

    def _base_attested(self, name: str) -> tuple[dict, dict]:
        fx = build_zephyr_arm_fixture(self.tmp / name)
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="ta-base",
            redact_secret=b"ta-secret",
        )
        return fx, att

    def test_TA00_happy_path_sigstore_tier3_passes(self) -> None:
        fx, att = self._base_attested("ta00")
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(self.tmp / "ss00", env)
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            require_builder_tier=3,
            require_hosted_runner=True,
            trusted_builders={
                "oidc_issuers": ["https://token.actions.githubusercontent.com"],
                "source_repositories": ["https://github.com/acme-odm/firmware-gateway"],
            },
        )
        self.assertEqual(ver["overall_verdict"], "PASS", ver)
        self.assertEqual(ver["pillars"]["builder_trust"]["verified_tier"], "TIER_3_SIGSTORE_REKOR_VERIFIED")
        self.assertTrue(ver["pillars"]["builder_trust"]["rekor_verified"])

    def test_TA01_sigstore_tier3_does_not_excuse_decoy_incomplete_map(self) -> None:
        fx, _ = self._base_attested("ta01")
        # Truncate map by keeping only .text header and odm_main so coverage drops below 95%
        decoy_map = self.tmp / "decoy.map"
        decoy_map.write_text(
            "Linker script and memory map\n"
            ".text           0x08000100     0x10\n"
            f" .text.main     0x08000100     0x10 {fx['proprietary_objs'][0]}\n",
            encoding="utf-8",
        )
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=decoy_map,
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="ta01-decoy",
            redact_secret=b"ta01-seed",
        )
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(self.tmp / "ss01", env)
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            require_builder_tier=3,
        )
        self.assertEqual(ver["pillars"]["builder_trust"]["status"], "PASS")
        self.assertEqual(ver["pillars"]["evidence_completeness"]["status"], "FAIL")
        self.assertEqual(ver["overall_verdict"], "FAIL")

    def test_TA02_sigstore_tier3_rejects_lto_monolithic_opaque_attribution(self) -> None:
        fx, _ = self._base_attested("ta02")
        info_sz = fx["binary_path"]
        # Rewrite map with GCC LTO ltrans0.ltrans.o swallowing executable bytes
        from cra_witness.binary_inspect import inspect_binary_executable_bytes
        disk_exec = inspect_binary_executable_bytes(info_sz)["exec_bytes"]
        lto_map = self.tmp / "lto.map"
        lto_map.write_text(
            "Linker script and memory map\n"
            f".text           0x08000100     0x{disk_exec:x}\n"
            f" .text.merged   0x08000100     0x{disk_exec:x} /build/firmware.ltrans0.ltrans.o\n",
            encoding="utf-8",
        )
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=lto_map,
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="ta02-lto",
            redact_secret=b"ta02-seed",
        )
        self.assertEqual(att["lto_opaque_bytes"], disk_exec)
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(self.tmp / "ss02", env)
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            require_builder_tier=3,
        )
        self.assertEqual(ver["pillars"]["builder_trust"]["status"], "PASS")
        self.assertEqual(ver["pillars"]["evidence_completeness"]["status"], "FAIL")
        self.assertTrue(any("LTO_ATTRIBUTION_OPAQUE" in e for e in ver["pillars"]["evidence_completeness"]["errors"]))
        self.assertEqual(ver["overall_verdict"], "FAIL")

    def test_TA03_sigstore_tier3_catches_trojan_third_party_archive_digest(self) -> None:
        fx, att = self._base_attested("ta03")
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(self.tmp / "ss03", env)
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            expected_archive_digests={"mbedtls": "f" * 64},
            strict_trusted_digests=True,
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            require_builder_tier=3,
        )
        self.assertEqual(ver["pillars"]["builder_trust"]["status"], "PASS")
        self.assertEqual(ver["pillars"]["evidence_completeness"]["status"], "FAIL")
        self.assertEqual(ver["overall_verdict"], "FAIL")

    def test_TA04_stale_expired_fulcio_cert_and_tampered_rekor_proof_fail(self) -> None:
        fx, att = self._base_attested("ta04")
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))

        # Stale integratedTime outside 120s Fulcio certificate window
        ss_stale = _make_fulcio_rekor_fixture(
            self.tmp / "ss04_stale",
            env,
            integrated_delta_sec=3600,
            cert_valid_seconds=120,
        )
        ver_stale = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss_stale["sigstore_bundle"],
            fulcio_ca_pem=ss_stale["fulcio_ca_pem"],
            rekor_pub_pem=ss_stale["rekor_pub_pem"],
        )
        self.assertEqual(ver_stale["overall_verdict"], "FAIL")

        # Tampered Rekor Merkle inclusion proof rootHash
        ss_rekor_bad = _make_fulcio_rekor_fixture(self.tmp / "ss04_rekor", env, tamper_rekor=True)
        ver_rekor = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss_rekor_bad["sigstore_bundle"],
            fulcio_ca_pem=ss_rekor_bad["fulcio_ca_pem"],
            rekor_pub_pem=ss_rekor_bad["rekor_pub_pem"],
        )
        self.assertEqual(ver_rekor["overall_verdict"], "FAIL")

    def test_TA05_cross_repo_identity_hijack_rejected(self) -> None:
        fx, att = self._base_attested("ta05")
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(
            self.tmp / "ss05",
            env,
            repo="rogue-fork/backdoor-fw",
            workflow_ref="rogue-fork/backdoor-fw/.github/workflows/build.yml@refs/heads/main",
        )
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            trusted_builders={
                "oidc_issuers": ["https://token.actions.githubusercontent.com"],
                "source_repositories": ["https://github.com/acme-odm/firmware-gateway"],
            },
        )
        self.assertEqual(ver["overall_verdict"], "FAIL")
        self.assertEqual(ver["pillars"]["builder_trust"]["status"], "FAIL")

    def test_TA06_spoofed_ci_env_var_stays_tier1_and_fails_tier2(self) -> None:
        fx = build_zephyr_arm_fixture(self.tmp / "ta06")
        att = attest_artifacts(
            binary_path=fx["binary_path"],
            map_path=fx["map_path"],
            priv_pem=self.priv,
            pub_pem=self.pub,
            key_id="spoofed-gha",
            redact_secret=b"ta06-seed",
            ci_env={"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "trusted/repo"},
        )
        self.assertEqual(att["builder_trust_tier"], "TIER_1_SELF_ASSERTED_KEY")
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            pub_pem=self.pub,
            require_builder_tier=2,
        )
        self.assertEqual(ver["overall_verdict"], "FAIL")
        self.assertEqual(ver["pillars"]["builder_trust"]["verified_tier"], "TIER_1_SELF_ASSERTED_KEY")

    def test_TA07_self_hosted_runner_rejected_under_hosted_runner_policy(self) -> None:
        fx, att = self._base_attested("ta07")
        env = json.loads(Path(att["bundle_path"]).read_text("utf-8"))
        ss = _make_fulcio_rekor_fixture(self.tmp / "ss07", env, runner_env="self-hosted")
        ver = verify_bundle(
            binary_path=fx["binary_path"],
            bundle_path=Path(att["bundle_path"]),
            sigstore_bundle=ss["sigstore_bundle"],
            fulcio_ca_pem=ss["fulcio_ca_pem"],
            rekor_pub_pem=ss["rekor_pub_pem"],
            require_hosted_runner=True,
        )
        self.assertEqual(ver["overall_verdict"], "FAIL")
        self.assertEqual(ver["pillars"]["builder_trust"]["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
