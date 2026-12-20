# Git-Safety Guards (`guards/`)

Protects repositories (especially those with large ignored data/cache directories or git worktrees) from destructive
commands across **Claude Code**, **Antigravity (`agy`)**, and **Codex**.

## Defense in Depth
1. **Universal git hook floor (`bin/git_guard.sh`):**
   - Refuses commits or merges that add a symlink, a file that would replace a *parent* of a shared directory (a file named `data` makes git delete the ignored `data/derived/`), or anything inside shared ignored directories (`data/derived`, `logs`, `.cache`, `.conda`, `.venv`, `.worktrees`).
   - Run `git_guard.sh --branch <ref> <into>` *before* `git merge` (a `pre-merge-commit` hook alone runs too late: git deletes an ignored directory when checking out a tracked symlink in its place!).
   - Install in a repository via `git config core.hooksPath <hooks-dir>` (`pre-commit`: `exec <abs-path>/git_guard.sh --staged commit`; `pre-merge-commit`: `exec <abs-path>/git_guard.sh --staged merge`). The older form that pipes `git diff --cached --raw --no-renames` into `git_guard.sh commit` still works but refuses any file name git has to quote (accents, quotes, tabs).
   - Add directories with `GIT_GUARD_EXTRA_DIRS="dir1|path/to/dir2"` (literal paths, additive only). Unknown refs and unreadable input are refused.
2. **Pre-execution CLI guards:**
   - **Claude Code:** merge `templates/claude_settings.json` into `<repo>/.claude/settings.json` (set the absolute path in the `PreToolUse` hook). The deny patterns only match text; the hook reads the real git subcommand/flags and also denies shell commands referencing secret paths (`credentials.env`, `~/.env`, `~/.ssh`, `~/.gnupg`, agent login files, `*_API_KEY*`/`*_SECRET*`/`*_PASSWORD*`).
   - **Antigravity:** copy `templates/agy_hooks.json` to `<repo>/.agents/hooks.json` (set absolute path to `guards/bin/agy_pretool_guard.py`). Returns `"deny"` on forbidden git commands and secret-path/key-name commands (including quote-split and `bash -c` evasions), and `"ask"` otherwise (respects `Always Allow` cache without weakening file-printing prompts).
   - **Codex:** `core/bin/sync_agents.py` automatically writes forbidden-only prefix rules (`git clean`, `git stash`, `git switch`) to `~/.codex/rules/multi_agent_git_safety.rules`.

## What this does not stop
The pre-execution guards catch accidents and simple evasions (`git -C . clean`, `git commit -nm`, `--no-verif`,
`git cl''ean`). They cannot see inside scripts or encoded commands, and other destructive commands (`rm -rf`,
`git reset --hard`, `git checkout -- .`) still go through your normal prompts. For a hard boundary use the agent's OS
sandbox and keep the only copy of important data outside any agent-writable tree.
