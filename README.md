# multi-agent-ops

A lightweight, file-based governance and coordination kit for running **Claude Code**, **Antigravity (`agy`)**, and **Codex** side by side across multiple repositories—from one neutral source of truth.

## Why This Exists
When you use more than one AI coding CLI on the same machine, safety rules, API-key guards, git protections, MCP tool permissions, and project instructions quickly drift into Claude-only configs. `multi-agent-ops` keeps **one neutral spec** (`YAML` + `Markdown`) and compiles/audits it cleanly into each agent's native config format—with zero background daemons and minimal token overhead.

## Quick Start (Clone & Let Your Agent Set It Up)
```bash
git clone https://github.com/mingzapingin/multi-agent-ops.git
cd multi-agent-ops
```
Then open **Claude Code**, **Antigravity (`agy`)**, or **Codex** inside `multi-agent-ops/` and tell it:
> *"Read `INSTALL_FOR_AGENTS.md` and configure `multi-agent-ops` for my workspace."*

Your agent will ask a few setup questions (workspace layout, CLIs, optional packs, key paths, safe Antigravity commands, and toolkit protection), create your gitignored local configs from `*.example.yaml`, run the fake-`$HOME` functional & security regression suite, and print the `--dry-run` + apply commands for **you** to run on your real `$HOME` (with private `0600` `*.bak-<timestamp>` backups).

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
| **`hpc-sge/`** | Grid Engine / HPC helpers (`agent_cpu.sh` for login-node CPU reaper budgets across `claude`/`agy`/`codex`, `qcheck.py` for queue crowdedness, `--plan`, and wait-vs-unrunnable diagnosis, smart `qwait.sh`, `job.qsub` template, `RULES.hpc.md`). |

---

## Per-Agent Parity Summary

| Capability | Claude Code | Antigravity (`agy`) | Codex |
|---|---|---|---|
| **Global rules** | `~/.claude/CLAUDE.md` (`@` import) | `~/.gemini/GEMINI.md` (managed blocks, < 24 KB) | `~/.codex/AGENTS.md` (managed blocks) |
| **Repo rules** | `<repo>/CLAUDE.md` | Thin `<repo>/AGENTS.md` pointer | Thin `<repo>/AGENTS.md` pointer |
| **Secret/key denies** | `~/.claude/settings.json` `Read`/`Edit`/`Bash` + `agy_pretool_guard.py --format claude` | `allowNonWorkspaceAccess=false`, `read_file` denies, `agy_pretool_guard.py` shell secret denies, safe-listed `allow` only | `approvals_reviewer="user"`, `lab` sandbox profile, token env vars dropped |
| **Git-safety denies** | `.claude/settings.json` + `agy_pretool_guard.py --format claude` + `git_guard.sh` | `.agents/hooks.json` (`deny` / `ask`) + `git_guard.sh` | `~/.codex/rules/multi_agent_git_safety.rules` + `git_guard.sh` |
| **Cross-CLI bus** | `SessionStart` + `UserPromptSubmit` hooks (`0` tokens idle) | `SessionStart` + `PreInvocation` (`invocationNum==0`, `0` tokens idle) | `bus.py check` at start/step boundaries |
| **Startup audit** | Read-only `SessionStart` audit | `~/.gemini/config/hooks.json` (read-only `agy_session_start.py`) | Manual (`check_agents.py`) |

---

## Security Hardening

Recent hardening across every module (covered by `tests/security_tests.py`):

- **Agent config sync & audit (`core/`):**
  - `agy_session_start.py` is strictly **read-only** — edits to rules reach agent configs only when the human runs `sync_agents.py`.
  - Claude Code deny rules use real absolute `//path` syntax for paths outside `~/` (rejecting ineffective single-slash `/path` rules) and optionally protect the toolkit itself (`protect_toolkit: true`).
  - Antigravity `permissions.allow` uses a strict **safelist** (`AGY_SAFE`, extendable via `agy_safe_commands` in `config.yaml`) instead of a blocklist.
  - `check_agents.py` verifies the full Claude deny list, Codex managed settings, and exact managed rule text; `sync_agents.py` refuses unpaired markers, escapes TOML paths, and creates unique `0600` backups.
- **Git guards & worktree merges (`guards/`, `worktrees/`):**
  - `git_guard.sh` reads NUL-separated `git diff --raw -z` (`--staged`), fails closed on unknown/option-like refs and malformed stdin, blocks files replacing the **parent** of a shared ignored directory (e.g. a file named `data` over `data/derived`), and honours `GIT_GUARD_EXTRA_DIRS`.
  - `worktree_merge.sh` resolves and pins one commit SHA before checking and merging, rejects invalid/leading-`-` task IDs, drops env overrides of the guard binary, and alarms if any shared directory disappears or becomes a symlink.
  - `agy_pretool_guard.py` pairs regexes with a shell tokenizer (quotes, `-C`/`-c`, redirections, flag clusters like `-nm`, abbreviated `--no-verif`, `bash -c`, `eval`, `git -c alias.*`, heredocs) to deny **both** forbidden git commands and shell commands referencing secrets (`credentials.env`, `~/.env`, `~/.ssh`, `~/.gnupg`, agent login files, `*_API_KEY*`/`*_SECRET*`/`*_PASSWORD*`) in both `--format agy` and `--format claude`.
- **Cross-CLI bus (`bus/`):**
  - Strict message-ID validation (`MSG_ID_RE`) prevents path traversal in `read`/`ack`/`unhold`; `--body-file` refuses hidden paths (allowing `.worktrees`).
  - Sender identity is derived (never declared); `supervisor` privileges require every ancestor agent process to have started in a configured `supervisor_dirs` path (or a human terminal there), and folder names can never collide with reserved `supervisor`/`all`.
  - `fcntl.flock` serializes owner-lock and ack updates; runtime directories are enforced `0700` (`0600` files); control/bidi characters are stripped and hook output frames bus text as data, not instructions.
- **MCP bridge & sealed repos (`mcp/`):**
  - `stdio_http_bridge.py` takes URLs only from the installed `servers.yaml`, requires registered non-writable helpers (with optional `helper_sha256` pin), disables HTTP redirects and plain-HTTP proxies, filters every `tools/list` reply regardless of reply ID, and allowlists MCP methods.
  - `mcp_setup.py --user` denies running/editing headers helpers by hand; `check_mcp.py` scans URLs and inline args for embedded keys and fails closed on `literature: sealed` repos across Claude, Antigravity, and Codex (`web_search = "disabled"`).
- **HPC helpers (`hpc-sge/`):**
  - `qwait.sh` validates numeric intervals (min 10 s), exits `5` (`UNKNOWN`) after consecutive `qstat` failures rather than falsely treating a scheduler hiccup as job completion, and calls `qcheck.py` when a job hits `max_qw`.
  - `qcheck.py` is strictly read-only (`qstat`, `qhost`, `qconf -sq`, verification-only `qalter -w v <digits>` — never called on other users' or held jobs), strips ANSI escapes, control chars, and Unicode bidi overrides from untrusted multi-user SGE text, filters option-like queue names (`-evil`) before `qconf -sq`, caps `--mine --limit` (default 20, max 100), and rejects malformed CLI arguments (exit `64`).

## Reducing Approval Prompts Safely (`agy_safe_commands`)
By default `AGY_SAFE` is minimal so Antigravity never auto-runs file-printing or arbitrary-code commands. To avoid repetitive prompts on safe daily commands without weakening API-key or git safety, extend `agy_safe_commands` in your local `config.yaml` and re-run `core/bin/sync_agents.py`:
- **Safe to auto-allow:** non-file-printing workflow commands whose underlying guardrails stay active — e.g. `git add`, `git commit`, `git show`, `git mv`, `git tag`, `git fetch`, `chmod` (including `chmod +x`), `touch`, `bash -n`, `python3 -m py_compile`, SGE commands (`qstat`, `qsub`, `qalter`, `qdel`, `qhost`, `qconf`), and exact absolute paths to trusted helpers (`<repo>/hpc-sge/bin/qcheck.py`, `qwait.sh`, `agent_cpu.sh`, and read-only `<repo>/bus/bin/bus.py check|board|whoami|read`).
- **Keep prompting (never put in `agy_safe_commands`):** file-printing or arbitrary-execution commands (`cat`, `head`, `tail`, `grep`, `python`, `bash`, `sh`, `cp`, `rm`, `git push`, `bus.py post`). Instruct agents to use built-in file-read tools instead of shell `cat`/`tail`/`grep`.
- **Defense in depth:** even for auto-allowed prefixes, `agy_pretool_guard.py` still denies forbidden git flags (`--no-verify`, `-n`) and secret paths, `git_guard.sh` still enforces the pre-commit hook floor, and the agent's OS sandbox blocks `$HOME` secrets.

## Requirements
- **Python ≥ 3.11** (for `tomllib` in `sync_agents.py`, `check_agents.py`, `mcp_setup.py`, `check_mcp.py`) + **PyYAML** (`pip install pyyaml`).
- `bus/bin/bus.py`, `guards/bin/agy_pretool_guard.py`, and `hpc-sge/bin/qcheck.py` are **stdlib-only** (`bus.py` and `qcheck.py` run even on Python 3.6+).
- Run the self-contained fake-`$HOME` functional & vulnerability regression suite (`tests/run_tests.py`, which also runs all 9 security suites in `tests/security_tests.py`) after any change:
  ```bash
  python3 tests/run_tests.py
  ```
