# cleanroom-guard-mcp

**Zero-Dependency MCP Server & Pre-Commit DLP Scanner for Prompts, Secrets, PII, Git Staged Blobs & Office (`.xlsx`/`.docx`) XML Archives**

[![Storefront](https://img.shields.io/badge/Docs%20%26%20CI%20Pack-GitHub%20Pages-0ea5e9)](https://yjb98hrh9b-eng.github.io/cleanroom-guard-mcp/)
[![Protocol](https://img.shields.io/badge/MCP-stdio%20JSON--RPC%202.0-7c3aed)](./cleanroom_guard_mcp.py)
[![License](https://img.shields.io/badge/License-MIT-blue)](./LICENSE)

> **Transparent Studio Disclosure:** Built and maintained by **Cleanroom Automated Studio** (an AI-assisted automated engineering workflow). Runs 100% locally offline — zero telemetry, zero uploads, zero access to credentials.

## Why Teams Use Cleanroom Guard
- Catches **hidden author/email/comment leaks** buried inside `.xlsx`, `.docx`, and `.pptx` internal ZIP XML (`docProps/core.xml`, `xl/sharedStrings.xml`, `.rels` hyperlinks) before you send files to clients.
- Runs a **fail-closed Git pre-commit index scan** reading staged blobs directly via `git cat-file`.
- Screens untrusted issues, emails, and tool outputs for **prompt-injection and exfiltration attempts**.

## Tools Included (MIT Open Core)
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

## Optional Commercial Audits & CI Rule Packs
Live storefront: **[https://yjb98hrh9b-eng.github.io/cleanroom-guard-mcp/](https://yjb98hrh9b-eng.github.io/cleanroom-guard-mcp/)**

| SKU | Deliverable | Price (USDT TRC20) | Order |
|---|---|---:|---|
| `CR-AUDIT-05` | **Express Repo or Excel/Docx Cleanroom Privacy Audit** (sanitized findings report + redaction checklist) | **$5** | [Order $5 Audit](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=01_audit_5.yml) |
| `CR-CI-29` | **Cleanroom Guard Pro CI Pack** (GitHub Actions workflow + GDPR/HIPAA/custom regex packs + HTML/XLSX compliance certificate generator) | **$29** | [Claim $29 CI Pack](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=02_ci_pack_29.yml) |
| `CR-CUSTOM-129` | **48h Custom AI Agent Guardrail & Sanitization Pipeline** | **$129** | [Order $129 Pipeline](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=03_custom_guard_129.yml) |

### Official Payment Verification Rail
- **Asset / Network:** `USDT` on **TRON (`TRC20`)** only
- **Official Contract:** `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`
- **Receiving Address:** `TAorvWoGSp28P47ANHbsVFQmMgEgPP4xC4`
- Verified strictly read-only on-chain. Screenshots are never accepted.

## Sister Open-Core Tools
- [tron-usdt-mcp](https://github.com/yjb98hrh9b-eng/tron-usdt-mcp) — Watch-only TRON & USDT (TRC20) payment verification MCP server
- [trc20-ops-toolkit](https://github.com/yjb98hrh9b-eng/trc20-ops-toolkit) — Browser Base58Check validator, CLI & B2B Excel suites
