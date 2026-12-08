<div align="center">

# cra-witness

<!-- mcp-name: io.github.menomemo/cra-witness -->

**Prove what code actually linked into compiled firmware — without disclosing proprietary source code.**

[![CI](https://github.com/menomemo/cra-witness/actions/workflows/ci.yml/badge.svg)](https://github.com/menomemo/cra-witness/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20third--party-brightgreen.svg)](pyproject.toml)

</div>

> [!NOTE]
> **Experimental MIT Technical Preview (`v0.3.2`)**: `cra-witness` binds a compiled firmware binary (`ELF32`, `ELF64`, or `Mach-O 64-bit`) to linker-map executable byte accounting, dead-stripped object reachability, salted RFC 6962 Merkle commitments, and DSSE / Sigstore verification. It provides technical build and reachability evidence; it does **not** constitute an EU Cyber Resilience Act (CRA) legal conformity assessment or prove runtime exploitability or active exploitation status (CRA Art. 14).

---

## Why `cra-witness`?

Hardware brands placing connected devices on the EU market must substantiate SBOM, vulnerability triage, and technical documentation claims for firmware built by external ODMs — even when the ODM refuses to share C source code.

Meanwhile, conventional binary scanners inspect strings inside compiled flash images and raise false-positive CVEs for dead-stripped library code that the linker never included.

| Approach | Requires ODM Source? | Separates Linked vs. Dead-Stripped `.o`? | Verifies Upstream `.a` Digests? | External Verification Cost |
| :--- | :---: | :---: | :---: | :--- |
| **Post-build binary scanners** | No | No (high false positives) | Partial | Commercial licenses |
| **Lockfile-only SBOMs** | Often CI access | No (misses `--gc-sections`) | No | Weak binary binding |
| **Manual source code audit** | Yes (NDA friction) | Manual | Manual | Slow / high legal friction |
| **`cra-witness`** | **No (`0` source exported)** | **Yes (`GNU ld`, `ld.lld`, `ld64`)** | **Yes (`--strict-trusted-digests`)** | **MIT CLI, GitHub Action & MCP** |

---

## Installation

`cra-witness` uses **zero third-party Python runtime dependencies** (only Python `>= 3.10` standard library, `openssl`, and `ar`).

### From GitHub Release `v0.3.2`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --no-deps https://github.com/menomemo/cra-witness/releases/download/v0.3.2/cra_witness-0.3.2-py3-none-any.whl
```

### From Git Tag or Local Checkout

```bash
pip install --no-build-isolation --no-deps "git+https://github.com/menomemo/cra-witness.git@v0.3.2"
```

Verify installation:

```bash
cra-witness --version
```

---

## 30-Second Quickstart

Run the self-contained demonstration immediately after install (creates ephemeral keys in a temporary directory, attests an ARM Cortex-M4 ELF32 binary + `GNU ld` map with zero source export, triages a dead-stripped object via CycloneDX VEX, and exercises an `ACCEPT` / `REJECT` policy gate):

```bash
cra-witness demo
```

Machine-readable JSON mode for scripts and agents:

```bash
cra-witness demo --json
```

---

## Core Workflows

### 1. Attest a Firmware Build (ODM CI — Zero Source Exported)

Generate an ECDSA P-256 keypair once (`keygen`), compile and link with a linker map (`-Wl,-Map=firmware.map` for GNU `ld`, `-Map=firmware.map` for `ld.lld`, or `-Wl,-map,firmware.map` for Apple `ld64`), then run `attest`:

```bash
cra-witness keygen --priv-out odm_priv.pem --pub-out odm_pub.pem

cra-witness attest \
  --bin build/firmware.elf \
  --map build/firmware.map \
  --priv-key odm_priv.pem \
  --pub-key odm_pub.pem \
  --key-id odm-ci-p256-01
```

This writes `build/firmware.cra-witness.dsse.json` (containing `0` proprietary source bytes and stripped host paths) plus a private `build/firmware.cra-witness.private-openings.json` vault if an auditor ever requests selective disclosure of a single object unit via `disclose-unit`.

You can also wrap a link step directly with `cra-witness wrap --out build/app --priv-key odm_priv.pem -- clang ...`.

### 2. Independently Verify Evidence & Triage CVEs (Buyer QA)

Without touching ODM source code, verify the binary SHA-256, DSSE / optional Sigstore Bundle v0.3 signature, linker-map coverage (`>= 95%`), LTO opacity (`<= 5%`), and approved archive hashes:

```bash
cra-witness verify \
  --bin firmware.elf \
  --bundle firmware.cra-witness.dsse.json \
  --pub-key odm_pub.pem \
  --trusted-digests trusted-archives.json \
  --strict-trusted-digests
```

Check whether a CVE's affected `.o` object was actually linked or dead-stripped into CycloneDX 1.6 VEX:

```bash
cra-witness vex \
  --bin firmware.elf \
  --bundle firmware.cra-witness.dsse.json \
  --pub-key odm_pub.pem \
  --cve CVE-2026-DEMO-PKCS12 \
  --component mbedtls \
  --affected-object pkcs12_legacy.c.o
```

### 3. Enforce Release Policy as Code (`accept`)

Define release rules in JSON (see [examples/release-policy.example.json](examples/release-policy.example.json)):

```bash
cra-witness accept \
  --bin firmware.elf \
  --bundle firmware.cra-witness.dsse.json \
  --pub-key odm_pub.pem \
  --policy release-policy.json \
  --markdown-out ACCEPTANCE_RECEIPT.md
```

Returns exit code `0` (`ACCEPT`) or `1` (`REJECT`), structured JSON on stdout, and an audit-ready Markdown **Firmware Release Acceptance Receipt**.

### 4. GitHub Actions (Self-Contained Composite Action)

The action installs `cra-witness` automatically in an isolated runner environment — no prior `pip install` step required:

```yaml
- name: Gate incoming ODM firmware release
  uses: menomemo/cra-witness@v0.3.2
  with:
    mode: accept
    binary: dist/firmware.elf
    bundle: dist/firmware.cra-witness.dsse.json
    pub-key: keys/odm_pub.pem
    policy: .github/release-policy.json
    markdown-out: ACCEPTANCE_RECEIPT.md
```

Supports `mode: attest`, `mode: verify`, and `mode: accept`, exposing `outputs.bundle-path`, `outputs.verdict`, `outputs.decision`, and `outputs.receipt-path`.

### 5. AI Agents & MCP (`cra-witness mcp`)

Run the built-in stdio JSON-RPC 2.0 MCP server (`io.github.menomemo/cra-witness` in [`server.json`](server.json)):

```json
{
  "mcpServers": {
    "cra-witness": {
      "command": "cra-witness",
      "args": ["mcp"]
    }
  }
}
```

Or via `cra-witness-mcp` / `python3 -m cra_witness.mcp_server`. Exposed read-only tools:

| MCP Tool | Purpose |
| :--- | :--- |
| `inspect_binary` | Inspect ELF32/ELF64 or Mach-O headers, SHA-256, and executable byte totals |
| `verify_bundle` | Run 5-pillar DSSE / Sigstore bundle, map coverage, LTO, and archive digest checks |
| `evaluate_cve_vex` | Evaluate CVE reachability against live vs. dead-stripped `.o` units into CycloneDX 1.6 VEX |
| `evaluate_release_policy` | Gate a release against a buyer's declarative Acceptance-as-Code JSON policy |
| `generate_odm_kit` | Generate English & Simplified Chinese CI setup instructions (`esp-idf`, `zephyr`, `cmake`) |

---

## How Verification Works (5 Security Pillars)

1. **Signature Integrity** — Verifies the DSSE ECDSA P-256 envelope or bound Sigstore Bundle v0.3 leaf signature.
2. **Artifact Identity** — Confirms the on-disk binary SHA-256 and executable section/segment byte counts match the attested statement.
3. **Evidence Completeness** — Checks executable byte coverage (`>= 95%`), rejects opaque whole-program LTO (`*.ltrans*.o` / `ld-temp.o` `> 5%` fails `LTO_ATTRIBUTION_OPAQUE`), and pins `.a` SHA-256 digests (`--strict-trusted-digests`).
4. **Builder Trust (`Tier 1`–`Tier 3`)** — Never promotes unverified `GITHUB_ACTIONS=true` environment variables beyond `TIER_1_SELF_ASSERTED_KEY`; upgrades to `Tier 2`/`Tier 3` only upon cryptographic Fulcio X.509 OIDC OID (`1.3.6.1.4.1.57264.1.*`) and Rekor RFC 6962 inclusion verification.
5. **Selective Disclosure** — Verifies optional single-module RFC 6962 salted Merkle openings without revealing unrelated proprietary `.o` modules or local host build paths.

Even a `TIER_3_SIGSTORE_REKOR_VERIFIED` signature **fails** `overall_verdict` when paired with an incomplete linker map, opaque LTO build, or untrusted archive digest.

---

## Supported Toolchains & Scope

| Binary Format | Linker Map Parser | Tested Toolchain Examples |
| :--- | :--- | :--- |
| `ELF32-ARM` | GNU `ld` (incl. `.isr_vector`, wrapped lines, `--gc-sections`, `.glue_7` veneers) | `arm-none-eabi-gcc` (GNU `ld 2.45.1`), ESP-IDF, Zephyr |
| `ELF64-AArch64` | LLVM `ld.lld` (tabular maps, mapping symbol dedup) | `zig cc` / `zig ld.lld 0.14.0` |
| `MachO64` | Apple `ld64` / `ld_prime` | Apple `clang` (`-Wl,-dead_strip`) |

**Current Limitations**:
- Requires object-level build attribution (`-ffunction-sections -Wl,--gc-sections`) and build-time linker map emission (`-Wl,-Map=...`).
- Proprietary IAR/Keil `.map` parsers are not yet implemented.
- Offline Sigstore verification validates supplied `sigstore.bundle.v0.3+json` artifacts against provided Fulcio CA & Rekor PEMs without external TUF network calls.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
python3 demo/run_demo.py --json
```

Set `CRA_WITNESS_TOOLCHAINS_DIR` (containing `xpack-arm-none-eabi-gcc*` and/or `zig*`) or ensure `arm-none-eabi-gcc` and `zig` are on `PATH` to execute the real cross-compiler ELF suites alongside unit fixtures.

## License

MIT — see [LICENSE](LICENSE). Copyright © 2026 Alyx.
