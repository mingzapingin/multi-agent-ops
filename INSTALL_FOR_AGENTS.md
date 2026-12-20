# Agent Onboarding Runbook (`INSTALL_FOR_AGENTS.md`)

Read this file when the user asks you to set up `multi-agent-ops` on their machine. Follow every step in order and
**never read, print, copy, or modify real API keys or login files**.

## Step 1 — Ask the user 6 setup questions
Before editing anything, ask the user:
1. **Workspace root:** What directory holds your project repos (e.g., `~/projects`)? Which directory(ies) should act as the `supervisor` address?
2. **Which CLIs do you use?** (`claude`, `agy`, `codex` — any subset or all three.)
3. **Which optional packs do you want?**
   - `mcp/` (per-repo tiered MCP + stdio-to-HTTP auth bridge)
   - `worktrees/` (parallel 1-worktree-per-task workflow)
   - `hpc-sge/` (HPC / SGE login-node CPU, `qcheck.py` queue planner/diagnoser, and `qwait.sh`)
4. **Key paths to guard (paths only, never contents!):** Which `~/.config/<service>/credentials.env` folders or login paths should be listed in `core/services.yaml`?
5. **Safe workflow commands for Antigravity (`agy_safe_commands`):** If using `agy`, do you want to pre-allow safe non-file-printing daily commands (e.g., `git add`, `git commit`, `git show`, `chmod`, `bash -n`, `python3 -m py_compile`, plus `qstat`/`qsub` and exact paths to `qcheck.py`/`qwait.sh`/`agent_cpu.sh` if using `hpc-sge/`) so agents don't pause on routine steps?
6. **Toolkit protection (`protect_toolkit`):** Is this a deployed copy (`protect_toolkit: true`, denying agents from editing toolkit scripts/hooks) or a development checkout (`false`)?

## Step 2 — Create local gitignored configs
Copy the `*.example.yaml` templates to their gitignored local paths and fill in the user's answers:
- `config.example.yaml` → `config.yaml` (set `workspace_root`, `supervisor_dirs`, `python_bin` — verify `python_bin` is Python ≥ 3.11 with `pyyaml` — plus `agy_safe_commands`, `protect_toolkit`, and `packs`).
- `core/services.example.yaml` → `core/services.yaml` (paths and metadata only; never secrets).
- *(If `mcp/` selected)* `mcp/servers.example.yaml` → `mcp/servers.yaml` and `mcp/repos.example.yaml` → `mcp/repos.yaml`.

Confirm `git status` shows none of those local config files as tracked.

## Step 3 — Run the self-contained test & vulnerability suite
Run the fake-`$HOME` test suite (which executes both functional tests and all 9 security/vulnerability regression suites in `tests/security_tests.py`) before touching anything outside this repo:
```bash
<python_bin> tests/run_tests.py
```
All tests must pass (`ALL TESTS PASSED`).

## Step 4 — Hand off the real-`$HOME` apply commands to the user
**Golden rule:** Do not silently overwrite the user's `$HOME` agent configs without a dry run. Give the user these exact commands to run in their own terminal (every modified file is backed up as `*.bak-<timestamp>`):

```bash
# 1. Dry-run preview of changes to ~/.claude, ~/.codex, ~/.gemini
<python_bin> core/bin/sync_agents.py --dry-run

# 2. Apply sync
<python_bin> core/bin/sync_agents.py

# 3. Verify 0 WARN, 0 FAIL
<python_bin> core/bin/check_agents.py
```

Read the dry run with the user before applying: it lists every Antigravity auto-allow rule that will be removed. To
avoid repetitive prompts safely, add non-file-printing workflow commands to `agy_safe_commands` in `config.yaml` (e.g.,
`git add`, `git commit`, `git show`, `chmod`, `bash -n`, `python3 -m py_compile`, `qstat`, `qsub`, and exact absolute
paths to `hpc-sge/bin/qcheck.py` / `qwait.sh` / `agent_cpu.sh` or read-only `bus/bin/bus.py check|board|whoami|read`),
while keeping `cat`/`head`/`tail`/`grep`/`python`/`bash`/`rm`/`git push` out of the allowlist. Sync never runs by
itself; after changing or pulling this repo, review `git log -p core/` and rerun it. In a deployed copy set
`protect_toolkit: true` in `config.yaml`.

For **Claude Code**, also tell the user to add one `@` import line to `~/.claude/CLAUDE.md` pointing to `<abs-path>/core/RULES.md` (and optionally `<abs-path>/hpc-sge/RULES.hpc.md` if using the HPC pack).

If the **`mcp/`** pack was selected, also give:
```bash
<python_bin> mcp/bin/mcp_setup.py --user          # dry run
<python_bin> mcp/bin/mcp_setup.py --user --apply  # apply tiers
<python_bin> mcp/bin/check_mcp.py                 # audit
```

## Step 5 — Onboard individual project repos
For each project repo the user wants managed:
1. Add a thin `AGENTS.md` from `core/templates/repo_AGENTS.md` pointing Codex/Antigravity to `CLAUDE.md`.
2. If the repo has `.claude/skills/`, copy `core/templates/repo_skills.json` to `<repo>/.agents/skills.json`.
3. If the repo wants git-safety guards:
   - Install `guards/bin/git_guard.sh --staged` via `git config core.hooksPath` (see `guards/README.md`).
   - Copy `guards/templates/agy_hooks.json` to `<repo>/.agents/hooks.json` (update the absolute path to `guards/bin/agy_pretool_guard.py`).
   - Merge `guards/templates/claude_settings.json` (denies and the `PreToolUse` hook, with its absolute path) into `<repo>/.claude/settings.json`.
4. *(If `mcp/` selected)* Add the repo to `mcp/repos.yaml` and run `mcp/bin/mcp_setup.py <repo> --apply`.

## Step 6 — 30-second live smoke test (after restarting CLIs)
1. In an onboarded repo, confirm `git stash list` and `cat ~/.config/svc/credentials.env` are blocked before execution, while `git status -sb` passes.
2. From a supervisor directory (your own terminal, or a session started there), post a test ping via `bus/bin/bus.py post --to <repo> --subject "Bus smoke test"`, send a prompt in that repo's Claude or Antigravity session, verify the 1-line header ping arrives once and debounces to 0 tokens on the next turn, then `bus.py ack <id>`.
