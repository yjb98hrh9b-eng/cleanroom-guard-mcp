# Installation Guide (`cleanroom-guard-mcp`) — For AI Coding Agents & Users

Zero external Python dependencies (`Python >= 3.10` standard library only). Transport: `stdio` JSON-RPC 2.0 (`protocolVersion: 2024-11-05`).

## 1. Download & Verify

```bash
git clone https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp.git
cd cleanroom-guard-mcp
python3 test_cleanroom.py
```

Expected: `rc=0` with all local unit & JSON-RPC protocol tests passing.

## 2. Configure MCP Client (Cline / Claude Desktop / Cursor / VS Code)

Add this entry to your MCP settings JSON (replace `/ABS/PATH/TO/cleanroom-guard-mcp` with the cloned folder path):

```json
{
  "mcpServers": {
    "cleanroom-guard-mcp": {
      "command": "python3",
      "args": ["/ABS/PATH/TO/cleanroom-guard-mcp/cleanroom_guard_mcp.py"]
    }
  }
}
```

## 3. Smoke Test Over stdio

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}\n' | python3 cleanroom_guard_mcp.py
```

Expected stdout contains `"serverInfo": {"name": "cleanroom-guard-mcp", "version": "1.0.0"}`.

## 4. Managed Commercial Services

Need a 24-hour batch audit or custom workflow? Open [Commercial Service Request](https://github.com/yjb98hrh9b-eng/cleanroom-guard-mcp/issues/new?template=commercial_service_request.yml) or email `24vivo@proton.me`.
