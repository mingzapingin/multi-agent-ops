# Antigravity CLI adapter (`agy`)

- **Settings:** `~/.gemini/antigravity-cli/settings.json`.
  - Sets `allowNonWorkspaceAccess = false`.
  - Adds `read_file(<abs path>)` to `permissions.deny` for every protected path (deny beats ask beats allow; denied reads also deny writes).
  - Keeps only safe-listed plain commands in `permissions.allow` (`pwd`, `ls`, `date`, `git status`, ... plus `agy_safe_commands` in `config.yaml`). Every other `command(...)` rule, including all `regex:` rules, is removed so it prompts first.
- **Instructions:** `~/.gemini/GEMINI.md` (managed blocks = `core/AGENT-RULES.md` + `core/RULES.md`, well under Antigravity's 24 KB per-file rule cap). Cumulative with repo `AGENTS.md` / `GEMINI.md`.
- **Hooks:** `~/.gemini/config/hooks.json`:
  - `multi-agent-ops-audit` (`SessionStart` → `core/bin/agy_session_start.py`, strict protojson, read-only: it reports drift and never runs the sync)
  - `multi-agent-ops-bus` (`SessionStart` + `PreInvocation` at `invocationNum == 0` → `bus/bin/bus.py`)
- **Repo git-safety hook:** `<repo>/.agents/hooks.json` → `guards/bin/agy_pretool_guard.py`, returning `"deny"` on forbidden git commands and `"ask"` otherwise (respects `Always Allow` cache while preserving secret-read prompts on file-printing commands).
- **MCP (optional):** Per-repo `<repo>/.agents/mcp_config.json` only (never global `~/.gemini/config/mcp_config.json`).
