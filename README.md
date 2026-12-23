# cleanroom-guard-mcp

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
