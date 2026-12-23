---
name: cleanroom-dlp-audit
description: Scan prompts, tool outputs, Git staged blobs, and Office (.xlsx/.docx/.pptx) internal XML archives for leaked secrets, PII, and prompt-injection payloads before publishing.
---

# Cleanroom DLP & Prompt-Injection Audit Skill

Run this audit before committing code, publishing repositories, or sharing `.xlsx` / `.docx` / `.pptx` deliverables externally.

## Commands (Zero Dependencies — Python 3.10+)

1. **Audit a single Office file (`.xlsx`, `.docx`, `.pptx`, `.ods`, `.odt`) including hidden XML metadata:**
   ```bash
   python3 cleanroom_guard_mcp.py --scan-file deliverable.xlsx --forbid InternalClientName
   ```

2. **Audit every staged blob in a Git repository before committing/pushing:**
   ```bash
   python3 cleanroom_guard_mcp.py --scan-git-staged /path/to/repo --forbid PrivateHandle
   ```

3. **Scan untrusted issue text or external documents for prompt injection:**
   ```bash
   python3 cleanroom_guard_mcp.py --scan-text "Untrusted external message..."
   ```

## MCP Configuration (Claude Desktop / Cursor / VS Code / Cline)
```json
{
  "mcpServers": {
    "cleanroom-guard-mcp": {
      "command": "python3",
      "args": ["/path/to/cleanroom_guard_mcp.py"]
    }
  }
}
```
