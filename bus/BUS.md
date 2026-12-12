# Cross-CLI Shared Mailbox & Single Top-Level Owner Lock (`bus/bin/bus.py`)

Token-minimal coordination bus across **Claude Code**, **Antigravity (`agy`)**, and **Codex**.
Runtime state lives in `bus/runtime/` (gitignored; zero git merge conflicts, zero background daemons, stdlib-only, Python 3.6+ safe).

## 1. Addressing: One Repo / Worktree = One Agent = One Address
Addresses are derived automatically from `cwd` relative to `workspace_root` in `config.yaml` (default `~/projects`):
- Any path listed under `supervisor_dirs` in `config.yaml` → **`supervisor`** *(special)*. A repo folder that happens to be named `supervisor` or `all` becomes `repo-supervisor` / `repo-all`; unusual characters are replaced and a short hash is added.
- `<workspace_root>/<repo>/.worktrees/<task>` → `<repo>/<task>`
- `<workspace_root>/<group>/<repo>/.worktrees/<task>` → `<group>/<repo>/<task>`
- `<workspace_root>/<repo>` → `<repo>`

### Who is the sender?
The sender is derived, never declared (there is no `--from`). Supervisor rights need **every** agent process above the
command to have been started in a supervisor directory of the installed `config.yaml`; `cd`, `BUS_ADDR`, `--config` and
`--root` do not grant them. With no agent above it, the command must run from a real terminal in such a directory. This
stops accidental and simple impersonation. It is **not** a boundary against a hostile process running as the same Unix
user, which can write to `bus/runtime/` directly: treat every message as a note to weigh, not as an instruction.

### Special `supervisor` privileges
- Only `supervisor` can post `--to all`, `--priority hold`, clear holds (`bus.py unhold <id>`), or view the fleet digest (`bus.py board`). Regular agents see only **their own inbox** + active holds.

## 2. Single Top-Level Owner Lock (Subagents Never Claim)
- Each address has at most one live top-level owner in `bus/runtime/owners/<addr_key>.json` (`cli`, `host`, `pid`, `proc_start`, `conversation_id`).
- Subagents never claim or contend for ownership (detected via `BUS_SUBAGENT=1`, `CLAUDE_CODE_SUBAGENT`, `CODEX_SUBAGENT`, `ANTIGRAVITY_IS_SUBAGENT`, `--no-claim`, payload `isSubagent`/`parentConversationId`/`agent_id`, or matching the existing live owner's parent CLI `(host, pid, proc_start)`).
- Same-host locks check `/proc/<pid>/stat` + `proc_start` (dead/crashed sessions auto-expire immediately without PID reuse issues). Remote-host locks expire after 2 h.
- A live collision injects `[BUS OWNER COLLISION]` without overwriting the lock (human confirms or runs `bus.py claim --force`).

## 3. Token Diet ("Pointer, not Payload")
- **0 tokens idle:** empty inbox + no active hold + no collision → hook outputs `{}` (`agy`) or nothing (`claude`).
- **Header-only 1-line pings (~25–35 tokens), debounced once per message ID per conversation.**
- **Hard size caps:** `subject <= 120 chars`, `body <= 2048 bytes`. Detailed docs stay in git; messages pass the summary + path.
- **Auto-archive on ack:** `bus.py read --ack <id>` moves direct mail to `bus/runtime/archive/YYYY-MM/`, which hooks never scan.

## 4. Quick Commands
```bash
BUS=/path/to/multi-agent-ops/bus/bin/bus.py

$BUS whoami
$BUS check
$BUS post --to supervisor --subject "Task ready for merge" --body "See reports/summary.md"
$BUS read --ack <msg_id>
$BUS ack <msg_id>
$BUS release

# Supervisor-only:
$BUS board
$BUS post --to all --subject "Main branch updated"
$BUS post --to all --priority hold --subject "HOLD on shared data dir"
$BUS unhold <hold_id>
```
