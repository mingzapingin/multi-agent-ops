# Antigravity CLI adapter (`agy`)

- **Settings:** `~/.gemini/antigravity-cli/settings.json`.
  - Sets `allowNonWorkspaceAccess = false`.
  - Adds `read_file(<abs path>)` to `permissions.deny` for every protected path (deny beats ask beats allow; denied reads also deny writes).
  - Removes file-printing commands (`cat`, `head`, `tail`, `less`, `grep`, `cp`, `python`, `python3`, ...) from `permissions.allow` so they prompt first.
- **Instructions:** `~/.gemini/GEMINI.md` (managed blocks = `core/AGENT-RULES.md` + `core/RULES.md`, well under Antigravity's 24 KB per-file rule cap). Cumulative with repo `AGENTS.md` / `GEMINI.md`.
- **Hooks:** `~/.gemini/config/hooks.json`:
  - `multi-agent-ops-audit` (`SessionStart` → `core/bin/agy_session_start.py`, strict protojson)
  - `multi-agent-ops-bus` (`SessionStart` + `PreInvocation` at `invocationNum == 0` → `bus/bin/bus.py`)
- **Repo git-safety hook:** `<repo>/.agents/hooks.json` → `guards/bin/agy_pretool_guard.py`, returning `"deny"` on forbidden git commands and `"ask"` otherwise (respects `Always Allow` cache while preserving secret-read prompts on file-printing commands).
- **MCP (optional):** Per-repo `<repo>/.agents/mcp_config.json` only (never global `~/.gemini/config/mcp_config.json`).
