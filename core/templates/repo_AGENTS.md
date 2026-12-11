# <Repo Name> — Agent Instructions (Codex / Antigravity)

This repository's authoritative rules live in `CLAUDE.md` (not duplicated here to avoid drift and Antigravity's 24 KB
per-file rule cap). Before doing any work in this repository or any worktree, read:
1. `CLAUDE.local.md` **if it exists in the current directory** (worktree ownership scope).
2. `CLAUDE.md` (project scope, hard rules, conventions).
3. `STATE.md` / `TASK.md` (current handoff and checkpoints).

Non-negotiables:
- Commit with explicit file pathspecs (`git commit -m "..." -- <paths>`); never `git add .`, `git clean`, `git stash`,
  `--no-verify`, or `git commit -n`.
- Never read, print, copy, or edit API keys or login files.
- Check the cross-CLI bus (`bus.py check`) when coordinating across sessions.
