# cleanroom-guard-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-yjb98hrh9b-eng-cleanroom-guard-mcp-d36faced/badge.svg)](https://www.tensorblock.co/mcp/servers/github-yjb98hrh9b-eng-cleanroom-guard-mcp-d36faced)

Scan prompts, staged Git content and Office documents locally for sensitive information. Review the findings before sharing files.

[Technical documentation](https://yjb98hrh9b-eng.github.io/cleanroom-guard-mcp/) · [MIT license](LICENSE)

> MIT open-source technical documentation and offline demo only. This GitHub Pages site does not host a storefront, process orders, or facilitate payments. AI-assisted automated engineering workflow.

## Why Teams Use Cleanroom Guard
- Catches **hidden author/email/comment leaks** buried inside `.xlsx`, `.docx`, and `.pptx` internal ZIP XML (`docProps/core.xml`, `xl/sharedStrings.xml`, `.rels` hyperlinks) before you send files to clients.
- Runs a **fail-closed Git pre-commit index scan** reading staged blobs directly via `git cat-file`.
- Screens untrusted issues, emails, and tool outputs for **prompt-injection and exfiltration attempts**.

## Tools Included (MIT)
| Tool | Purpose |
|---|---|
| `scan_prompt_injection` | Detects instruction-override, role-hijack, spoofed `<system>` tags, secret exfiltration, and wallet-drain coercion |
| `scan_secrets_and_pii` | Detects API tokens (`ghp_`, `sk-`, `AKIA`, `AIza`, `xox*`), private PEM keys, emails, phones, and custom literals (redacted output) |
| `audit_office_archive` | Inspects `.xlsx` / `.docx` / `.pptx` / `.ods` / `.odt` internal XML & `.rels` archives for hidden PII/secrets/injections |
| `audit_git_staged_index` | Fail-closed pre-commit audit across staged filenames and exact Git index blobs |

## Quick Start (Zero Dependencies — Python 3.10+)
```json
{
  "mcpServers": {
    "cleanroom-guard-mcp": {
      "command": "python3",
      "args": ["/absolute/path/to/cleanroom_guard_mcp.py"]
    }
  }
}
```

```bash
python3 cleanroom_guard_mcp.py --self-test
python3 cleanroom_guard_mcp.py --scan-file report.xlsx --forbid ClientSecretName
python3 cleanroom_guard_mcp.py --scan-git-staged .
python3 test_cleanroom.py
```

Includes open-standard Agent Skill: [`skills/cleanroom-dlp-audit/SKILL.md`](./skills/cleanroom-dlp-audit/SKILL.md).

---

## Managed 24h Batch Audits & Commercial Integration (AutoOps Studio)

Need a turnkey 24-hour batch run, custom automation adapter, or zero-macro Excel deliverable built on top of this MIT tool?

**Clean-Room Secrets, PII & Office XML Repository Audit**

| Fixed-Price Package | Included Deliverable (24h turnaround) |
|---|---|
| **Tier 1 — Pre-Push Scan ($29 / 24h)** | 1 repository or deliverable batch scanned for secret/PII/identifier leaks + findings report. |
| **Tier 2 — CI Gate Setup ($49 / 24h)** | Custom blocklist rules + pre-commit/GitHub Actions DLP gate configured for 1 repo. |
| **Tier 3 — Multi-Repo Audit ($129 / 24h)** | Up to 5 repos + `.xlsx`/`.docx` internal XML hygiene audit & remediation checklist. |

- **How ordering works (no upfront risk to either side):**
  1. Open a structured **[24h Commercial Service Request](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=commercial_service_request.yml)** or email **`24vivo@proton.me`** (`Subject: cleanroom-guard-mcp — Tier`).
  2. Receive written scope confirmation + a locked invoice reference (`A-ORD-...`) supporting **`USDT (TRC20)`** directly or multi-chain **`USDC` (Base / Solana / Arbitrum / Polygon / Ethereum), `BTC`, `ETH`, `SOL`** via non-custodial settlement.
  3. **Custom production starts only after written scope agreement and verified prepayment.**
- **Disclosure:** AutoOps Studio is an async-only, AI-assisted engineering studio delivering deterministic, test-verified outputs (no voice/video calls; no legal/regulatory certification).

### Instant 1-Click Multi-Chain Checkout (Non-Custodial — ATLOS)

Pay directly in **`USDT` / `USDC` / `DAI` / `PYUSD` / `ETH` / `BNB`** (Ethereum, Base, Arbitrum, Polygon, BNB Smart Chain, and TRON where enabled — zero custodial account, direct non-custodial smart-contract checkout via ATLOS):

- **[Buy Ready-Made Pro Pack — $19 USD](https://atlos.io/payment/55CPS8WJZzHasB)** (`A-SKU-CLEANROOM-19`): Cleanroom CI/Pre-Commit DLP & Office-XML Audit Rule Pack.
- **[Prepay 24h Managed Batch Audit / Custom Integration — $49 USD](https://atlos.io/payment/PJG7iyBjpEWLhE)** (`A-SKU-BATCH-49`): Confirm dataset/scope first via [Commercial Issue Form](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=commercial_service_request.yml) or `24vivo@proton.me` before custom production starts.
- After checkout completes, email your ATLOS Order/Tx reference to **`24vivo@proton.me`** (`Subject: A-SKU-CLEANROOM-19 Delivery`) for instant pack fulfillment.
