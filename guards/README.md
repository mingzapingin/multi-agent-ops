# Git-Safety Guards (`guards/`)

Protects repositories (especially those with large ignored data/cache directories or git worktrees) from destructive
commands across **Claude Code**, **Antigravity (`agy`)**, and **Codex**.

## Defense in Depth
1. **Universal git hook floor (`bin/git_guard.sh`):**
   - Refuses commits or merges that add a symlink or anything inside shared ignored directories (`data/derived`, `logs`, `.cache`, `.conda`, `.venv`, `.worktrees`).
   - Run `git_guard.sh --branch <ref> <into>` *before* `git merge` (a `pre-merge-commit` hook alone runs too late: git deletes an ignored directory when checking out a tracked symlink in its place!).
   - Install in a repository via `git config core.hooksPath <hooks-dir>` (wire `pre-commit` and `pre-merge-commit` to pipe `git diff --cached --raw --no-renames` into `git_guard.sh`).
2. **Pre-execution CLI guards:**
   - **Claude Code:** merge `templates/claude_settings.json` into `<repo>/.claude/settings.json`.
   - **Antigravity:** copy `templates/agy_hooks.json` to `<repo>/.agents/hooks.json` (set absolute path to `guards/bin/agy_pretool_guard.py`). Returns `"deny"` on forbidden git commands and `"ask"` otherwise (respects `Always Allow` cache without weakening secret-read prompts).
   - **Codex:** `core/bin/sync_agents.py` automatically writes forbidden-only prefix rules (`git clean`, `git stash`, `git switch`) to `~/.codex/rules/multi_agent_git_safety.rules`.
