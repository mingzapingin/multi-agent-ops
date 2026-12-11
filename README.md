# multi-agent-ops

A lightweight, file-based governance and coordination kit for running **Claude Code**, **Antigravity (`agy`)**, and **Codex** side by side across multiple repositories—from one neutral source of truth.

## Why This Exists
When you use more than one AI coding CLI on the same machine, safety rules, API-key guards, git protections, MCP tool permissions, and project instructions quickly drift into Claude-only configs. `multi-agent-ops` keeps **one neutral spec** (`YAML` + `Markdown`) and compiles/audits it cleanly into each agent's native config format—with zero background daemons and minimal token overhead.

## Quick Start (Clone & Let Your Agent Set It Up)
```bash
git clone <your-repo-url> multi-agent-ops
cd multi-agent-ops
```
Then open **Claude Code**, **Antigravity (`agy`)**, or **Codex** inside `multi-agent-ops/` and tell it:
> *"Read `INSTALL_FOR_AGENTS.md` and configure `multi-agent-ops` for my workspace."*

Your agent will ask a few setup questions, create your gitignored local configs from `*.example.yaml`, run the fake-`$HOME` test suite, and print the exact commands for **you** to apply to your real `$HOME` (with automatic `*.bak-<timestamp>` backups).

---

## Architecture (3 Core Modules + 3 Optional Packs)

### Core Modules (Recommended for Everyone)
| Module | What it does |
|---|---|
| **`core/`** | Single key/login guard list (`services.yaml`), cross-agent rules (`AGENT-RULES.md` + `RULES.md`), `sync_agents.py` & `check_agents.py` across Claude, Antigravity, and Codex, plus Antigravity's `SessionStart` audit hook and repo `AGENTS.md` / `.agents/skills.json` templates. |
| **`guards/`** | Multi-agent git safety: universal `git_guard.sh` (`core.hooksPath` blocking committed symlinks and ignored data dirs), Antigravity `PreToolUse` guard (`agy_pretool_guard.py`), Claude deny template, and Codex `forbidden`-only `.rules`. |
| **`bus/`** | Token-minimal cross-CLI per-address mailbox (`bin/bus.py`) and single top-level owner lock (`0` tokens when idle, header-only 1-line pings debounced once per message ID, special `supervisor` `all`/`hold`/`board`, subagents never claim or contend for ownership). |

### Optional Packs (Adopt Only What You Need)
| Pack | When to use it |
|---|---|
| **`mcp/`** | Per-repo tiered MCP governance (`allow` / `ask` / `deny` tool lists), multi-agent sealed-repo audits, and a generic `stdio_http_bridge.py` for Streamable HTTP MCP servers that require auth headers in Antigravity. |
| **`worktrees/`** | Parallel "supervisor + 1 git worktree per task" workflow (`main_lock.sh`, `worktree_new.sh`, `worktree_merge.sh` with pre-merge symlink guard and post-merge directory tripwire). |
| **`hpc-sge/`** | Grid Engine / HPC helpers (`agent_cpu.sh` for login-node CPU reaper budgets across `claude`/`agy`/`codex`, smart `qwait.sh`, `job.qsub` template, `RULES.hpc.md`). |

---

## Per-Agent Parity Summary

| Capability | Claude Code | Antigravity (`agy`) | Codex |
|---|---|---|---|
| **Global rules** | `~/.claude/CLAUDE.md` (`@` import) | `~/.gemini/GEMINI.md` (managed blocks, < 24 KB) | `~/.codex/AGENTS.md` (managed blocks) |
| **Repo rules** | `<repo>/CLAUDE.md` | Thin `<repo>/AGENTS.md` pointer | Thin `<repo>/AGENTS.md` pointer |
| **Secret/key denies** | `~/.claude/settings.json` `Read`/`Edit`/`Bash` | `allowNonWorkspaceAccess=false`, `read_file` denies, only safe-listed commands stay in allow | `approvals_reviewer="user"`, `lab` sandbox profile, token env vars dropped |
| **Git-safety denies** | `.claude/settings.json` + `git_guard.sh` | `.agents/hooks.json` (`deny` / `ask`) + `git_guard.sh` | `~/.codex/rules/multi_agent_git_safety.rules` + `git_guard.sh` |
| **Cross-CLI bus** | `SessionStart` + `UserPromptSubmit` hooks (`0` tokens idle) | `SessionStart` + `PreInvocation` (`invocationNum==0`, `0` tokens idle) | `bus.py check` at start/step boundaries |
| **Startup audit** | `SessionStart` hook | `~/.gemini/config/hooks.json` (`agy_session_start.py`) | Manual (`check_agents.py`) |

## Requirements
- **Python ≥ 3.11** (for `tomllib` in `sync_agents.py`, `check_agents.py`, `mcp_setup.py`, `check_mcp.py`) + **PyYAML** (`pip install pyyaml`).
- `bus/bin/bus.py` and `guards/bin/agy_pretool_guard.py` are **stdlib-only** (and `bus.py` runs even on Python 3.6+).
- Run the self-contained fake-`$HOME` test suite anytime:
  ```bash
  python3 tests/run_tests.py
  ```
