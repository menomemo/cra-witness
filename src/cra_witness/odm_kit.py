"""Bilingual ODM CI onboarding kit generator for EU Brand -> ODM -> Multi-Buyer compounding."""

from __future__ import annotations

from typing import Any


def generate_odm_onboarding_kit(
    product_family: str,
    build_system: str = "esp-idf",
    buyer_org: str = "EU Importer Brand",
    odm_org: str = "ODM Engineering Partner",
) -> dict[str, Any]:
    """Generates bilingual EN/ZH CI snippets and verify commands without source-code export."""
    bs = build_system.lower()
    if bs in ("esp-idf", "zephyr", "cmake"):
        map_hint = "build/<firmware>.map" if bs != "zephyr" else "build/zephyr/zephyr.map"
        elf_hint = "build/<firmware>.elf" if bs != "zephyr" else "build/zephyr/zephyr.elf"
        ci_cmd = (
            f"cra-witness attest --bin {elf_hint} --map {map_hint} "
            f"--compile-commands build/compile_commands.json "
            f"--priv-key \"$CRA_WITNESS_PRIV_PEM\" --pub-key odm_pub.pem --key-id odm-ci-01"
        )
    else:
        ci_cmd = (
            "cra-witness wrap --out build/firmware.bin --priv-key \"$CRA_WITNESS_PRIV_PEM\" "
            "--pub-key odm_pub.pem -- aarch64-linux-gnu-gcc -Os -ffunction-sections -fdata-sections "
            "-Wl,--gc-sections main.o libthirdparty.a"
        )

    bilingual_brief_md = f"""# {buyer_org} <-> {odm_org}: Zero-Source Build Witness Onboarding ({product_family})

## Why You Keep 100% of Your Source Code / 为什么无需提供任何源代码
- **English**: Deliver only the compiled firmware binary, `odm_pub.pem`, and `.cra-witness.dsse.json`. All proprietary `.c`/`.o` identifiers are blinded via salted RFC 6962 Merkle commitments (`source_bytes_exported: 0`). Dead-stripped `.o` library files are automatically marked `0 bytes` so false CVE alerts are filtered before reaching your team.
- **简体中文**: 贵司**无需交付任何源代码或内部模块命名**。仅需在 CI 编译链接阶段生成一份签名凭证（`.cra-witness.dsse.json`）与公钥。贵司自研 `.o` 模块均通过加盐 Merkle 承诺脱敏（`0` 字节源码导出），同时链接器裁剪掉的未启用开源 `.o` 会被自动排除，避免下游客户因误报漏洞反复要求返工。

## One-Step CI Command ({bs})
```bash
{ci_cmd}
```

## Reusable Across Product Lines / 一次集成，全产品线复用
Once integrated in `{product_family}` CI, the exact same hook generates verifiable bundles across downstream SKUs and customers.
"""
    return {
        "product_family": product_family,
        "build_system": bs,
        "ci_command": ci_cmd,
        "bilingual_brief_markdown": bilingual_brief_md,
        "artifacts_delivered_to_buyer": [
            f"{product_family}_firmware.bin",
            f"{product_family}_firmware.cra-witness.dsse.json",
            "odm_pub.pem",
        ],
        "artifacts_kept_private_at_odm": [
            "All .c/.h source files",
            "Link map (.map) & unredacted symbol table",
            "firmware.cra-witness.private-openings.json (revealed per-unit ONLY under NDA escalation)",
        ],
    }
