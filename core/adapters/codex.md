# Codex CLI adapter

- **Settings:** `~/.codex/config.toml`.
  - Sets `approvals_reviewer = "user"` and `default_permissions = "lab"`.
  - Managed TOML block sets `[shell_environment_policy] ignore_default_excludes = false` (drops `KEY`/`SECRET`/`TOKEN` env vars) and sandbox profile `lab` (`:root` read, `:workspace_roots`/`:tmpdir`/`:slash_tmp` write, `"<path>" = "deny"` per protected path).
- **Instructions:** `~/.codex/AGENTS.md` (managed blocks = `core/AGENT-RULES.md` + `core/RULES.md`). Ignored if `~/.codex/AGENTS.override.md` exists (audited as WARN).
- **Git-safety rules:** `~/.codex/rules/multi_agent_git_safety.rules` (`forbidden`-only prefix rules for `git clean`, `git stash`, `git switch`; never `allow` rules for file-printing commands).
- **Limits:** Codex prefix rules match leading argv tokens only (not mid-command flags like `--no-verify`, which git's own `core.hooksPath` hooks block). If a sandboxed command fails, Codex may offer to rerun unsandboxed: decline any request touching protected paths.
