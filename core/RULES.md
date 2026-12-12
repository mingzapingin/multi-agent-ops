# Operating Rules for Every AI Agent Session (Claude, Antigravity, Codex)

Source: `multi-agent-ops/core/RULES.md`. A repository's own `CLAUDE.md`/`AGENTS.md` may add rules but not weaken these.
Propose rule changes by filing a note in `bus/proposals/`.

## A. Where sessions run & coordination
- **OPS-A1** Start every session in the repository it works on (`cd <repo> && claude|agy|codex`), never in a parent
  folder: `.mcp.json`, `.agents/mcp_config.json`, project settings, `CLAUDE.md`/`AGENTS.md`, and `--resume` depend on
  the start directory.
- **OPS-A2** MCP servers (when using `mcp/`) are configured per repository from `mcp/repos.yaml` by `mcp_setup.py`.
  Never install project MCP servers at global/user scope; never enable `enableAllProjectMcpServers`. A sealed repo
  denies every literature/web server and tool across all configured agents. Use only allow-tier tools without asking;
  report unlisted tools rather than calling them.
- **OPS-A3** Cross-CLI notices and single-owner locks use `bus/bin/bus.py` (`bus/BUS.md`). Claude and Antigravity check
  automatically via lifecycle hooks (`0` tokens when idle); Codex runs `bus.py check` at session start and step
  boundaries. Only one top-level agent holds an address at a time; subagents never claim or contend for ownership.

## B. Git safety
- **OPS-B1** Commit with explicit file pathspecs: `git commit -m "..." -- <paths>`. Never `git add .`, `-A`, or a
  directory, and never silence git (`2>/dev/null`, `-q`). After committing, `git diff --cached --name-only` must be
  empty.
- **OPS-B2** Never commit a symlink to, or the contents of, an ignored data/cache directory: git deletes ignored files
  when a tracked path needs their place. Never run `git clean`, `git stash`, `--no-verify`, `git commit -n`, or touch
  `core.hooksPath` in guarded repositories.

## C. State, recovery & handoffs
- **OPS-C1** Commit and update `STATE.md` after every completed step so an interrupted session can resume cleanly.
- **OPS-C2** After a restart (`claude --resume` / `agy --resume` / `codex resume`), check `git status` and any in-flight
  jobs/logs before continuing from `STATE.md`.

## D. API keys and logins
- **OPS-D1** Keys and logins live only in `~/.config/<service>/credentials.env` (folder `700`, file `600`), never in a
  repo, `~/.env`, a settings `env` block, or a command line.
- **OPS-D2** Scripts that need a key load it from that hardcoded path and print only status / exception type, never the
  key, token, or request headers.
- **OPS-D3** The human user sets up, tests, and rotates keys. Never try to work around a permission deny.
- **OPS-D4** Every AI agent on the account (Claude, Codex, Antigravity) is guarded from one key list (`core/services.yaml`).
  The human runs `core/bin/sync_agents.py` after reviewing changes to this repo; hooks only audit. It syncs key denies, `RULES.md` + `AGENT-RULES.md`, bus hooks, Antigravity's `SessionStart`
  audit hook, and Codex git-safety rules; `core/bin/check_agents.py` must end `0 FAIL` after any key or agent update.
