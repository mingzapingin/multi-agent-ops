# Optional Pack: Parallel Worktrees (`worktrees/`)

Pattern for running multiple agents in parallel inside one repository:
- **Main tree (`main` / `master`):** Owned by one supervisor/coordinator session; shared files change only here while holding `main_lock.sh`.
- **One active task = one worktree (`.worktrees/<taskId>/`, branch `wt/<taskId>`):** Created by `worktree_new.sh`, sharing heavy ignored directories (`.venv`, `.conda`, `.cache`, `data/derived`, `logs`) by symlink so environments and datasets are never duplicated.
- **Safe merging (`worktree_merge.sh`):** Runs `guards/bin/git_guard.sh --branch` *before* `git merge --no-ff` (preventing a committed symlink from deleting the main tree's real ignored directories!) and checks post-merge that shared directories are still real directories.

## Required `.gitignore` lines in your project repo
Remember: a trailing slash (`data/derived/`) does **not** ignore a symlink! Add both forms:
```gitignore
.worktrees/
CLAUDE.local.md
/data/derived
/logs
/.cache
/.conda
/.venv
```
