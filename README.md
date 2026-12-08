# cra-witness (v0.3.1 — Experimental MIT Preview)

<!-- mcp-name: io.github.menomemo/cra-witness -->

Zero-source firmware build witness, **Acceptance-as-Code** release gate, and confidential supply-chain attestation CLI + MCP server.

> [!NOTE]
> **Status & Scope**: `cra-witness v0.3.1` is an experimental MIT-licensed technical preview. It binds an already-built firmware binary (`ELF32`, `ELF64`, or `Mach-O 64-bit`) to linker-map executable byte accountability (`GNU ld`, `LLVM ld.lld`, `Apple ld64`), dead-stripped `.o` component reachability, RFC 6962 salted Merkle commitments for proprietary units, and DSSE ECDSA P-256 / optional offline Sigstore v0.3 verification—**without requiring OEMs or ODMs to disclose proprietary C source code**.
>
> It does **not** constitute EU Cyber Resilience Act (CRA) legal conformity assessment or prove absence of runtime bugs, exploitability, or active exploitation status (CRA Art. 14).

---

## 30-Second Install & First Demo

Requires Python `>=3.10`, standard `openssl`, and `ar` (`0` third-party Python runtime dependencies).

### Option A — Install directly from GitHub Release `v0.3.1`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --no-deps https://github.com/menomemo/cra-witness/releases/download/v0.3.1/cra_witness-0.3.1-py3-none-any.whl
cra-witness demo --json
```

### Option B — Clone & install locally

```bash
git clone https://github.com/menomemo/cra-witness.git
cd cra-witness
python3 -m venv .venv
source .venv/bin/activate
pip install --no-build-isolation --no-deps .
cra-witness demo
```

`cra-witness demo` runs a self-contained out-of-the-box demonstration that creates an ephemeral ECDSA P-256 keypair, attests an ARM Cortex-M4 ELF32 firmware build + `GNU ld` map (`0` proprietary source bytes exported), verifies `not_affected` dead-strip VEX triage, returns `ACCEPT` on a clean drop, and returns `REJECT` on a tampered archive digest.

---

## Independent Evidence Verification & Acceptance-as-Code

### 1. Inspect an on-disk firmware binary

```bash
cra-witness inspect-binary --bin firmware.elf
```

### 2. Verify an ODM's `.cra-witness.dsse.json` bundle without source access

```bash
cra-witness verify \
  --bin firmware.elf \
  --bundle firmware.cra-witness.dsse.json \
  --pub-key odm_pub.pem \
  --trusted-digests trusted-archives.json \
  --strict-trusted-digests
```

### 3. Enforce declarative buyer release gates (`cra-witness accept`)

Encode your incoming firmware release policy in JSON (see [examples/release-policy.example.json](examples/release-policy.example.json)) and generate a structured JSON verdict + Markdown **Firmware Release Acceptance Receipt**:

```bash
cra-witness accept \
  --bin firmware.elf \
  --bundle firmware.cra-witness.dsse.json \
  --pub-key odm_pub.pem \
  --policy examples/release-policy.example.json \
  --markdown-out ACCEPTANCE_RECEIPT.md
```

Exit code is `0` for `ACCEPT` and `1` for `REJECT`.

### 4. GitHub Action Incoming Release Gate

```yaml
- uses: menomemo/cra-witness@v0.3.1
  with:
    mode: accept
    binary: dist/firmware.elf
    bundle: dist/firmware.cra-witness.dsse.json
    pub-key: keys/odm_pub.pem
    policy: .github/release-policy.json
    markdown-out: acceptance-receipt.md
```

---

## Agent-Native MCP Server (`cra-witness-mcp`)

`cra-witness` ships a zero-dependency stdio JSON-RPC 2.0 MCP server (`cra-witness-mcp`, namespace `io.github.menomemo/cra-witness` in [`server.json`](server.json)) exposing 5 read-only verification and compliance tools:

- `inspect_binary`
- `verify_bundle`
- `evaluate_cve_vex`
- `evaluate_release_policy`
- `generate_odm_kit`

Example MCP client config:

```json
{
  "mcpServers": {
    "cra-witness": {
      "command": "cra-witness-mcp"
    }
  }
}
```

Or without global PATH shims: `"command": "python3", "args": ["-m", "cra_witness.mcp_server"]`.

---

## Features & Architecture

- **Zero runtime Python dependencies**: Pure Python standard library + system `openssl` and `ar`.
- **Multi-linker executable accounting**:
  - **GNU `ld`** (ARM Cortex-M / Zephyr / ESP-IDF style maps, 2-line wrapped rows, `Archive member included`, `Discarded input sections`, `.glue_7`/`.vfp11_veneer` veneers, and toolchain runtime isolation into `sdk_runtime_bytes`)
  - **LLVM `ld.lld`** (`VMA LMA Size Align Out In Symbol` tabular maps, ARM64 `$x` mapping-symbol deduplication, ThinLTO `ld-temp.o` opacity detection)
  - **Apple `ld64` / `ld_prime`** (Mach-O `__TEXT` executable segment bounds and symbol-table attribution)
- **Confidentiality by construction**:
  - Exports `0` proprietary source bytes.
  - Normalizes internal `.o` labels via `sanitize_unit_label` (strips `/Users/...`, `/home/...`, `/var/folders/...`, `/tmp/...`).
  - Commits proprietary units in an RFC 6962 salted Merkle tree so single modules can be selectively disclosed (`disclose-unit`) without exposing unrelated modules.
- **Trust-model enforcement (`verify`)**:
  - Keeps `GITHUB_ACTIONS=true` environment variables without cryptographic OIDC proof at `TIER_1_SELF_ASSERTED_KEY`.
  - Verifies **Sigstore Bundle v0.3** (`--sigstore-bundle`, `--fulcio-ca`, `--rekor-pub`, `--trusted-builders`, `--require-hosted-runner`) checking Fulcio X.509 CA chain, OIDC OID extensions (`1.3.6.1.4.1.57264.1.*`), leaf-key DSSE signature, and RFC 6962 Rekor inclusion proof.
  - Fails `LTO_ATTRIBUTION_OPAQUE` when monolithic LTO objects (`*.ltrans*.o`, `ld-temp.o`) exceed `5%` of on-disk executable bytes.
  - Separates `builder_trust` from `evidence_completeness` and `artifact_identity`.

## Running Tests & Full Toolchain Demo

```bash
python3 -m unittest discover -s tests -v
python3 demo/run_demo.py --json
```

Set `CRA_WITNESS_TOOLCHAINS_DIR` (containing `xpack-arm-none-eabi-gcc*` and/or `zig*`) or have `arm-none-eabi-gcc` / `zig` on `PATH` to execute the real cross-compiler ELF tests alongside synthetic fixtures.

## License

MIT — see [LICENSE](LICENSE).
