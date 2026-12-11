# Optional Pack: Per-Repo Tiered MCP Governance & Auth Bridge (`mcp/`)

Controls which AI agents see which MCP servers in which repositories:
- **Never global:** Project MCP servers are written strictly per repo (`.mcp.json` + `.claude/settings.json` for Claude; `.agents/mcp_config.json` for Antigravity), never in user/global configs.
- **Tool tiers (`allow` / `ask` / `deny`):** Enforced both in agent settings (`mcp_setup.py --user --apply`) and inside `bin/stdio_http_bridge.py` (only `allow` + `ask` tools are exposed or forwarded).
- **Sealed repositories (`literature: sealed`):** `bin/check_mcp.py` audits Claude (`.claude/settings.json`), Antigravity (no `.agents/mcp_config.json` servers, `antigravity: "yes"` forbidden), and Codex (no `.codex/config.toml` `mcp_servers` or `web_search`).
- **Generic stdio-to-HTTP auth bridge (`bin/stdio_http_bridge.py`):** For agents without a `headersHelper` field (like Antigravity), runs a local headers helper script in-memory, speaks MCP Streamable HTTP (JSON & SSE, `Mcp-Session-Id`), filters `tools/list`, blocks non-permitted `tools/call`, and safely attaches or drops server replies lacking an `id` (which break strict Go MCP clients).

## Setup
1. Copy `servers.example.yaml` → `servers.yaml` and `repos.example.yaml` → `repos.yaml` (both gitignored).
2. Preview and apply user-level tool tiers:
   ```bash
   python3 mcp/bin/mcp_setup.py --user
   python3 mcp/bin/mcp_setup.py --user --apply
   ```
3. Preview and apply per-repo configs:
   ```bash
   python3 mcp/bin/mcp_setup.py <repo-rel-path>
   python3 mcp/bin/mcp_setup.py <repo-rel-path> --apply
   ```
4. Audit everything:
   ```bash
   python3 mcp/bin/check_mcp.py
   ```
