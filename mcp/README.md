# Optional Pack: Per-Repo Tiered MCP Governance & Auth Bridge (`mcp/`)

Controls which AI agents see which MCP servers in which repositories:
- **Never global:** Project MCP servers are written strictly per repo (`.mcp.json` + `.claude/settings.json` for Claude; `.agents/mcp_config.json` for Antigravity), never in user/global configs.
- **Tool tiers (`allow` / `ask` / `deny`):** Enforced both in agent settings (`mcp_setup.py --user --apply`) and inside `bin/stdio_http_bridge.py` (only `allow` + `ask` tools are exposed or forwarded).
- **Sealed repositories (`literature: sealed`):** `bin/mcp_setup.py <repo> --apply` writes the Claude denies (creating `.claude/settings.json` if needed) and `web_search = "disabled"` in `.codex/config.toml` (Codex searches a web cache by default, and reads this file only in projects you have trusted). `bin/check_mcp.py` fails on any missing deny, any server in `.mcp.json` or `.agents/mcp_config.json`, `antigravity: "yes"`, and any Codex MCP server or enabled web search. Sealing covers tools, not the shell: block `curl`-style network access with the agent's sandbox.
- **Generic stdio-to-HTTP auth bridge (`bin/stdio_http_bridge.py`):** For agents without a `headersHelper` field (like Antigravity), runs a local headers helper script in-memory, speaks MCP Streamable HTTP (JSON & SSE, `Mcp-Session-Id`), filters every tool list, blocks non-permitted `tools/call` and unlisted MCP methods, and safely attaches or drops server replies lacking an `id` (which break strict Go MCP clients).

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

## Key safety
- The bridge takes its address only from the installed `servers.yaml`; `--helper` must be registered. It no longer accepts
  `--url`, `--servers` or `--repos`.
- The headers helper prints a key, so agents are denied running or editing it. Review it, then pin it with
  `helper_sha256` (on the server, or on a repo row that has its own `helper`). It must not be group- or world-writable.
- These denies match text. An agent that can read the key file can still leak it: use limited-scope keys and a sandbox.
