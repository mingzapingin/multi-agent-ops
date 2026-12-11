#!/usr/bin/env python3
"""Cross-CLI per-address mailbox and single top-level owner lock (multi-agent-ops/bus/bin/bus.py).

- Stdlib-only, Python 3.6+ compatible, zero background daemons, atomic JSON writes.
- Reads workspace_root & supervisor_dirs from `config.yaml` (with simple stdlib parsing; no PyYAML required).
- Runtime state lives under `bus/runtime/` (gitignored; override via --bus-dir or MULTI_AGENT_BUS_DIR).
"""
import argparse
import datetime
import json
import os
import re
import secrets
import socket
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_BUS_DIR = REPO_ROOT / "bus" / "runtime"
DEFAULT_CONFIG = REPO_ROOT / "config.yaml"

MAX_SUBJECT = 120
MAX_BODY = 2048
OWNER_REMOTE_TTL = 7200
OWNER_NOPID_TTL = 3600

ADDR_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/-]*$")


def _load_simple_config(config_path=None):
    """Parse workspace_root and supervisor_dirs from config.yaml without requiring PyYAML."""
    p = Path(config_path) if config_path else DEFAULT_CONFIG
    cfg = {"workspace_root": str(Path.home() / "projects"), "supervisor_dirs": []}
    if not p.exists():
        return cfg
    in_sup = False
    for raw in p.read_text().splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if re.match(r"^workspace_root\s*:", line):
            in_sup = False
            val = line.split(":", 1)[1].strip().strip("'\"")
            if val:
                cfg["workspace_root"] = val
        elif re.match(r"^supervisor_dirs\s*:", line):
            in_sup = True
        elif in_sup and re.match(r"^\s*-\s+", line):
            item = re.sub(r"^\s*-\s+", "", line).strip().strip("'\"")
            if item:
                cfg["supervisor_dirs"].append(item)
        elif not line.startswith(" "):
            in_sup = False
    return cfg


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_addr(addr):
    if not addr or ".." in addr or "__" in addr or not ADDR_RE.match(addr):
        raise ValueError(f"invalid bus address: {addr!r}")
    return addr.strip("/")


def addr_key(addr):
    return validate_addr(addr).replace("/", "__")


def resolve_addr(cwd=None, explicit=None, project_root=None, supervisor_dirs=None, config_path=None):
    if explicit:
        return validate_addr(explicit)
    env_addr = os.environ.get("BUS_ADDR", "").strip()
    if env_addr:
        return validate_addr(env_addr)
    cfg = _load_simple_config(config_path)
    root_raw = project_root or os.environ.get("BUS_ROOT") or cfg["workspace_root"]
    root = Path(os.path.expanduser(str(root_raw))).resolve()
    p = Path(cwd or os.getcwd()).resolve()

    sup_list = list(supervisor_dirs) if supervisor_dirs is not None else list(cfg["supervisor_dirs"])
    # Default: multi-agent-ops repo itself maps to supervisor if no supervisor_dirs were configured.
    if not sup_list:
        sup_list = [str(REPO_ROOT)]
    for sd in sup_list:
        sp = Path(os.path.expanduser(str(sd)))
        if not sp.is_absolute():
            sp = root / sp
        sp = sp.resolve()
        if p == sp:
            return "supervisor"
        # Subdirectories of multi-agent-ops (or a dedicated controls dir) also map to supervisor,
        # while child repos under workspace_root keep their own addresses.
        if sp != root and sp in p.parents:
            # If the subdir has its own .git, treat it as its own repo address instead of supervisor.
            cur = p
            has_child_git = False
            while cur != sp and cur != cur.parent:
                if (cur / ".git").exists():
                    has_child_git = True
                    break
                cur = cur.parent
            if not has_child_git:
                return "supervisor"

    try:
        rel = p.relative_to(root).parts
    except ValueError:
        safe = re.sub(r"[^a-zA-Z0-9._-]", "_", p.name or "session")
        return validate_addr(safe)
    if not rel:
        return "supervisor"
    # Detect `<prefix>/.worktrees/<task>` at any depth -> `<prefix>/<task>`
    for i, part in enumerate(rel):
        if part == ".worktrees" and i + 1 < len(rel) and i >= 1:
            return validate_addr("/".join(rel[:i]) + "/" + rel[i + 1])
    # Walk from p up to root to find the nearest repo root (containing .git), else use top-level path
    cur = p
    while cur != root and root in cur.parents:
        if (cur / ".git").exists():
            return validate_addr("/".join(cur.relative_to(root).parts))
        cur = cur.parent
    return validate_addr("/".join(rel[:2]) if len(rel) >= 2 and (root / rel[0] / rel[1]).is_dir() else rel[0])


def _ensure_private_dir(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass


def atomic_write_json(path, obj):
    path = Path(path)
    _ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(obj, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, str(path))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_json(path, default=None):
    path = Path(path)
    if not path.exists():
        return {} if default is None else default
    try:
        return json.loads(path.read_text())
    except Exception:
        return {} if default is None else default


def _unlink(path):
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass


# ---- Top-level process detection & single-owner lock ----

def _proc_info(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        rest = stat.rsplit(")", 1)[1].split()
        state, ppid, start = rest[0], int(rest[1]), int(rest[19])
        comm = Path(f"/proc/{pid}/comm").read_text().strip()
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore")
        return {"pid": pid, "state": state, "ppid": ppid, "start": start, "comm": comm, "cmd": cmd}
    except Exception:
        return None


def find_agent_process(hint_cli=None):
    """Walk ancestors to find the top-level interactive agent process (claude/agy/codex)."""
    p = os.getppid()
    seen = set()
    while p > 1 and p not in seen:
        seen.add(p)
        info = _proc_info(p)
        if not info:
            break
        comm, cmd = info["comm"], info["cmd"]
        argv0 = cmd.split(None, 1)[0] if cmd.strip() else ""
        base0 = os.path.basename(argv0)
        if comm == "claude" or base0 == "claude":
            return "claude", p, info["start"]
        if comm == "codex" or base0 == "codex":
            return "codex", p, info["start"]
        if comm in ("agy", "antigravity", "antigravity-cli") or base0 in ("agy", "antigravity", "antigravity-cli"):
            return "agy", p, info["start"]
        if comm.startswith("language_server") and ("antigravity" in argv0 or ".gemini" in argv0):
            return "agy", p, info["start"]
        p = info["ppid"]
    return (hint_cli or "unknown"), None, None


def is_subagent(payload=None, no_claim=False):
    if no_claim:
        return True
    for var in ("BUS_SUBAGENT", "CLAUDE_CODE_SUBAGENT", "CODEX_SUBAGENT", "ANTIGRAVITY_IS_SUBAGENT"):
        if os.environ.get(var, "").strip().lower() in ("1", "true", "yes"):
            return True
    if isinstance(payload, dict):
        if payload.get("isSubagent") or payload.get("parentConversationId") or payload.get("agent_id"):
            return True
    return False


def owner_is_alive(rec):
    if not isinstance(rec, dict) or not rec.get("addr"):
        return False
    host = socket.gethostname()
    pid = rec.get("pid")
    if rec.get("host") == host and isinstance(pid, int):
        info = _proc_info(pid)
        if not info or info["state"] == "Z":
            return False
        if rec.get("proc_start") is not None and info["start"] != rec.get("proc_start"):
            return False
        return True
    ts = rec.get("last_seen_epoch") or rec.get("started_epoch") or 0
    ttl = OWNER_NOPID_TTL if pid is None else OWNER_REMOTE_TTL
    return (time.time() - ts) < ttl


def owner_path(bus_dir, addr):
    return Path(bus_dir) / "owners" / f"{addr_key(addr)}.json"


def check_or_claim_owner(bus_dir, addr, cli=None, conv_id="", claim=True, force=False, subagent=False):
    """Single top-level owner lock per address. Subagents NEVER claim or trigger collisions."""
    if subagent:
        return "subagent", None
    op = owner_path(bus_dir, addr)
    det_cli, pid, proc_start = find_agent_process(hint_cli=cli)
    use_cli = cli or det_cli
    host = socket.gethostname()
    cur = load_json(op, default=None)
    if cur and owner_is_alive(cur):
        same_proc = (pid is not None and cur.get("host") == host and cur.get("pid") == pid
                     and cur.get("proc_start") == proc_start)
        same_conv = bool(conv_id and cur.get("conversation_id") == conv_id)
        if same_proc or same_conv:
            if same_proc and conv_id and cur.get("conversation_id") and cur.get("conversation_id") != conv_id:
                return "subagent", cur
            if claim:
                cur["last_seen"] = now_iso()
                cur["last_seen_epoch"] = time.time()
                atomic_write_json(op, cur)
            return "owned", cur
        if not force:
            return "collision", cur
    if not claim:
        return "free", None
    now = time.time()
    rec = {
        "addr": addr,
        "cli": use_cli,
        "host": host,
        "pid": pid,
        "proc_start": proc_start,
        "conversation_id": conv_id or "",
        "started": now_iso(),
        "started_epoch": now,
        "last_seen": now_iso(),
        "last_seen_epoch": now,
    }
    atomic_write_json(op, rec)
    return "claimed", rec


def release_owner(bus_dir, addr, force=False):
    op = owner_path(bus_dir, addr)
    if not op.exists():
        return False, "no owner lock present"
    cur = load_json(op, default={})
    if not force and owner_is_alive(cur):
        _, pid, proc_start = find_agent_process()
        same_proc = (pid is not None and cur.get("host") == socket.gethostname()
                     and cur.get("pid") == pid and cur.get("proc_start") == proc_start)
        if not same_proc:
            return False, (f"lock held by live {cur.get('cli')} pid={cur.get('pid')} on {cur.get('host')} "
                           f"(pass --force to override)")
    _unlink(op)
    return True, f"released owner lock for {addr}"


# ---- Mailbox storage ----

def inbox_dir(bus_dir, addr):
    return Path(bus_dir) / "inboxes" / addr_key(addr)


def broadcast_ack_path(bus_dir, addr):
    return Path(bus_dir) / "broadcast_acks" / f"{addr_key(addr)}.json"


def archive_dir(bus_dir):
    ym = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m")
    return Path(bus_dir) / "archive" / ym


def slugify(text, maxlen=24):
    s = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    return (s[:maxlen].strip("-") or "msg")


def post_message(bus_dir, from_addr, to_addr, subject, body="", priority="info"):
    from_addr = validate_addr(from_addr)
    if to_addr != "all":
        to_addr = validate_addr(to_addr)
    subject = " ".join(subject.strip().splitlines()).strip()
    if not subject:
        raise ValueError("subject cannot be empty")
    if len(subject) > MAX_SUBJECT:
        raise ValueError(f"subject too long ({len(subject)} > {MAX_SUBJECT} chars)")
    body_bytes = body.encode("utf-8")
    if len(body_bytes) > MAX_BODY:
        raise ValueError(f"body too large ({len(body_bytes)} > {MAX_BODY} bytes); put details in git and pass the path")
    if (to_addr == "all" or priority == "hold") and from_addr != "supervisor":
        raise PermissionError("only supervisor may post `to: all` or `priority: hold`")

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    from_short = from_addr.split("/")[-1][:16]
    msg_id = f"{stamp}_{from_short}_{slugify(subject)}_{secrets.token_hex(2)}"
    msg = {
        "id": msg_id,
        "from": from_addr,
        "to": to_addr,
        "priority": priority,
        "subject": subject,
        "body": body,
        "created": now_iso(),
    }
    bus_dir = Path(bus_dir)
    if priority == "hold":
        dest = bus_dir / "holds" / f"{msg_id}.json"
    elif to_addr == "all":
        dest = bus_dir / "broadcast" / f"{msg_id}.json"
    else:
        dest = inbox_dir(bus_dir, to_addr) / f"{msg_id}.json"
    atomic_write_json(dest, msg)
    return msg, dest


def list_messages(bus_dir, addr):
    bus_dir = Path(bus_dir)
    unread = []
    ib = inbox_dir(bus_dir, addr)
    if ib.is_dir():
        for name in sorted(os.listdir(str(ib))):
            if name.endswith(".json"):
                m = load_json(ib / name, default=None)
                if m:
                    m["_scope"] = "direct"
                    unread.append(m)
    bc_dir = bus_dir / "broadcast"
    if bc_dir.is_dir():
        acked = set(load_json(broadcast_ack_path(bus_dir, addr), default=[]))
        for name in sorted(os.listdir(str(bc_dir))):
            if name.endswith(".json"):
                mid = name[:-5]
                if mid in acked:
                    continue
                m = load_json(bc_dir / name, default=None)
                if m and m.get("from") != addr:
                    m["_scope"] = "broadcast"
                    unread.append(m)
    holds = []
    h_dir = bus_dir / "holds"
    if h_dir.is_dir():
        for name in sorted(os.listdir(str(h_dir))):
            if name.endswith(".json"):
                m = load_json(h_dir / name, default=None)
                if m:
                    m["_scope"] = "hold"
                    holds.append(m)
    return unread, holds


def find_message(bus_dir, addr, msg_id):
    bus_dir = Path(bus_dir)
    for scope, p in (
        ("direct", inbox_dir(bus_dir, addr) / f"{msg_id}.json"),
        ("broadcast", bus_dir / "broadcast" / f"{msg_id}.json"),
        ("hold", bus_dir / "holds" / f"{msg_id}.json"),
    ):
        if p.exists():
            return scope, p, load_json(p)
    return None, None, None


def ack_message(bus_dir, addr, msg_id):
    scope, p, msg = find_message(bus_dir, addr, msg_id)
    if not p:
        return False, f"message not found for {addr}: {msg_id}"
    if scope == "hold":
        return False, "holds are cleared only by supervisor via `bus.py unhold <id>`"
    if scope == "broadcast":
        ap = broadcast_ack_path(bus_dir, addr)
        acked = load_json(ap, default=[])
        if msg_id not in acked:
            acked.append(msg_id)
            atomic_write_json(ap, acked[-500:])
        return True, f"acked broadcast {msg_id} for {addr}"
    ad = archive_dir(bus_dir)
    ad.mkdir(parents=True, exist_ok=True)
    msg["acked_by"] = addr
    msg["acked_at"] = now_iso()
    atomic_write_json(ad / f"{msg_id}.json", msg)
    _unlink(p)
    return True, f"archived {msg_id}"


def unhold_message(bus_dir, from_addr, msg_id):
    if from_addr != "supervisor":
        return False, "only supervisor may run `bus.py unhold`"
    hp = Path(bus_dir) / "holds" / f"{msg_id}.json"
    if not hp.exists():
        return False, f"hold not found: {msg_id}"
    msg = load_json(hp)
    ad = archive_dir(bus_dir)
    ad.mkdir(parents=True, exist_ok=True)
    msg["cleared_by"] = from_addr
    msg["cleared_at"] = now_iso()
    atomic_write_json(ad / f"{msg_id}.json", msg)
    _unlink(hp)
    return True, f"cleared hold {msg_id}"


def fmt_header(m):
    tag = f"[{m.get('priority', 'info')}]"
    has_body = bool((m.get("body") or "").strip())
    exe = str(Path(__file__).resolve())
    act = f"run: {exe} read --ack {m['id']}" if has_body else f"run: {exe} ack {m['id']}"
    if m.get("_scope") == "hold":
        act = "ACTIVE HOLD (wait for supervisor unhold)"
    return f"  - {m['id']} {tag} from={m.get('from')}: \"{m.get('subject')}\" ({act})"


def _seen_path(conv_id, bus_dir, artifact_dir=None, state_dir=None):
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", conv_id or "default")
    if state_dir:
        return Path(state_dir) / f"bus_seen_{safe}.json"
    if artifact_dir:
        return Path(artifact_dir) / "scratch" / f".bus_seen_{safe}.json"
    # Store inside private user-owned bus_dir/seen (mode 0700), never a predictable shared /tmp path.
    return Path(bus_dir) / "seen" / f"{safe}.json"


def run_hook(bus_dir, agent, event, explicit_addr=None, project_root=None, config_path=None, state_dir=None, no_claim=False):
    raw = "" if sys.stdin.isatty() else sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}

    if agent == "agy" and event == "PreInvocation" and payload.get("invocationNum", 0) != 0:
        print("{}")
        return 0

    cwd = payload.get("cwd") or os.getcwd()
    conv_id = payload.get("conversationId") or payload.get("session_id") or ""
    artifact_dir = payload.get("artifactDirectoryPath")
    sub = is_subagent(payload, no_claim=no_claim)
    addr = resolve_addr(cwd=cwd, explicit=explicit_addr, project_root=project_root, config_path=config_path)

    owner_status, owner_rec = check_or_claim_owner(
        bus_dir, addr, cli=agent, conv_id=conv_id,
        claim=True, force=False, subagent=sub,
    )

    unread, holds = list_messages(bus_dir, addr)
    sp = _seen_path(conv_id or f"{agent}_{addr_key(addr)}", bus_dir=bus_dir, artifact_dir=artifact_dir, state_dir=state_dir)
    seen = set(load_json(sp, default=[]))
    new_unread = [m for m in unread if m["id"] not in seen]

    lines = []
    if owner_status == "collision" and owner_rec:
        lines.append(
            f"[BUS OWNER COLLISION] {addr} is already owned by live {owner_rec.get('cli')} "
            f"(host={owner_rec.get('host')}, pid={owner_rec.get('pid')}, since={owner_rec.get('started')}). "
            f"Stop and confirm with the user before editing (or run `bus.py claim --force` to take over)."
        )
    if holds:
        lines.append(f"[BUS HOLD] {len(holds)} active hold(s):")
        for h in holds:
            lines.append(fmt_header(h))
    if new_unread:
        lines.append(f"[BUS] {len(new_unread)} new message(s) for {addr}:")
        for m in new_unread:
            lines.append(fmt_header(m))
        seen.update(m["id"] for m in new_unread)
        atomic_write_json(sp, sorted(seen)[-500:])

    if not lines:
        if agent == "agy":
            print("{}")
        return 0

    msg_text = "\n".join(lines)
    if agent == "agy":
        print(json.dumps({"injectSteps": [{"systemMessage": {"systemMessage": msg_text}}]}))
    else:
        print(msg_text)
    return 0


def cmd_board(bus_dir, from_addr):
    if from_addr != "supervisor":
        print("refused: `bus.py board` is supervisor-only (regular agents use `bus.py check`)", file=sys.stderr)
        return 2
    bus_dir = Path(bus_dir)
    holds_dir = bus_dir / "holds"
    holds = sorted(f[:-5] for f in os.listdir(str(holds_dir)) if f.endswith(".json")) if holds_dir.is_dir() else []
    print(f"Active holds: {len(holds)}" + (f" ({', '.join(holds)})" if holds else ""))
    addrs = set()
    for sub in ("inboxes", "owners"):
        d = bus_dir / sub
        if d.is_dir():
            for name in os.listdir(str(d)):
                key = name[:-5] if sub == "owners" and name.endswith(".json") else name
                addrs.add(key.replace("__", "/"))
    if not addrs:
        print("No active addresses yet.")
        return 0
    for a in sorted(addrs):
        unread, _ = list_messages(bus_dir, a)
        ow = load_json(owner_path(bus_dir, a), default=None)
        if ow and owner_is_alive(ow):
            ow_s = f"{ow.get('cli')}@{ow.get('host')} pid={ow.get('pid')}"
        else:
            ow_s = "free"
        print(f"  {a:32s} owner={ow_s:28s} unread={len(unread)}")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--bus-dir", default=os.environ.get("MULTI_AGENT_BUS_DIR", str(DEFAULT_BUS_DIR)))
    ap.add_argument("--root", default=os.environ.get("BUS_ROOT"))
    ap.add_argument("--config", default=str(DEFAULT_CONFIG))
    sub = ap.add_subparsers(dest="cmd")

    p_who = sub.add_parser("whoami", help="show resolved address and owner status")
    p_who.add_argument("--cwd")
    p_who.add_argument("--addr")

    p_post = sub.add_parser("post", help="send a short message to an address (or `all` as supervisor)")
    p_post.add_argument("--to", required=True)
    p_post.add_argument("--subject", required=True)
    p_post.add_argument("--body", default="")
    p_post.add_argument("--body-file")
    p_post.add_argument("--priority", choices=("info", "action", "hold"), default="info")
    p_post.add_argument("--from", dest="from_addr")

    p_chk = sub.add_parser("check", help="list unread headers + active holds for this address")
    p_chk.add_argument("--addr")
    p_chk.add_argument("--quiet", action="store_true")

    p_rd = sub.add_parser("read", help="read one message by ID")
    p_rd.add_argument("id")
    p_rd.add_argument("--addr")
    p_rd.add_argument("--ack", action="store_true")

    p_ack = sub.add_parser("ack", help="acknowledge and archive a message by ID")
    p_ack.add_argument("id")
    p_ack.add_argument("--addr")

    p_uh = sub.add_parser("unhold", help="supervisor: clear an active hold")
    p_uh.add_argument("id")
    p_uh.add_argument("--from", dest="from_addr")

    p_bd = sub.add_parser("board", help="supervisor: 1-line-per-address overview")
    p_bd.add_argument("--from", dest="from_addr")

    p_cl = sub.add_parser("claim", help="claim top-level ownership of this address")
    p_cl.add_argument("--addr")
    p_cl.add_argument("--cli", choices=("claude", "agy", "codex"))
    p_cl.add_argument("--force", action="store_true")
    p_cl.add_argument("--no-claim", action="store_true")

    p_rl = sub.add_parser("release", help="release ownership lock for this address")
    p_rl.add_argument("--addr")
    p_rl.add_argument("--force", action="store_true")

    p_hk = sub.add_parser("hook", help="run as Claude/Antigravity lifecycle hook")
    p_hk.add_argument("--agent", choices=("agy", "claude"), required=True)
    p_hk.add_argument("--event", choices=("SessionStart", "PreInvocation", "UserPromptSubmit"), required=True)
    p_hk.add_argument("--addr")
    p_hk.add_argument("--state-dir")
    p_hk.add_argument("--no-claim", action="store_true")

    a = ap.parse_args()
    if not a.cmd:
        ap.error("a subcommand is required")
    bus_dir = Path(a.bus_dir)

    if a.cmd == "whoami":
        addr = resolve_addr(cwd=a.cwd, explicit=a.addr, project_root=a.root, config_path=a.config)
        ow = load_json(owner_path(bus_dir, addr), default=None)
        alive = owner_is_alive(ow) if ow else False
        print(f"address: {addr}")
        print(f"owner:   {ow.get('cli')}@{ow.get('host')} pid={ow.get('pid')} (alive={alive})" if ow else "owner:   free")
        return 0

    if a.cmd == "post":
        from_addr = resolve_addr(explicit=a.from_addr, project_root=a.root, config_path=a.config)
        body = Path(a.body_file).read_text() if a.body_file else a.body
        try:
            msg, _ = post_message(bus_dir, from_addr, a.to, a.subject, body=body, priority=a.priority)
        except (ValueError, PermissionError) as e:
            print(f"refused: {e}", file=sys.stderr)
            return 2
        print(f"posted {msg['id']} ({from_addr} -> {msg['to']}, {msg['priority']})")
        return 0

    if a.cmd == "check":
        addr = resolve_addr(explicit=a.addr, project_root=a.root, config_path=a.config)
        unread, holds = list_messages(bus_dir, addr)
        if not unread and not holds:
            if not a.quiet:
                print(f"{addr}: 0 unread")
            return 0
        if holds:
            print(f"[BUS HOLD] {len(holds)} active hold(s):")
            for h in holds:
                print(fmt_header(h))
        if unread:
            print(f"[BUS] {len(unread)} unread for {addr}:")
            for m in unread:
                print(fmt_header(m))
        return 0

    if a.cmd == "read":
        addr = resolve_addr(explicit=a.addr, project_root=a.root, config_path=a.config)
        scope, p, msg = find_message(bus_dir, addr, a.id)
        if not msg:
            print(f"not found: {a.id}", file=sys.stderr)
            return 1
        print(f"id:       {msg['id']}")
        print(f"from:     {msg['from']}")
        print(f"to:       {msg['to']} ({scope})")
        print(f"priority: {msg['priority']}")
        print(f"created:  {msg['created']}")
        print(f"subject:  {msg['subject']}")
        if (msg.get("body") or "").strip():
            print("---")
            print(msg["body"].rstrip())
        if a.ack and scope != "hold":
            ok, note = ack_message(bus_dir, addr, a.id)
            print(f"({note})")
        return 0

    if a.cmd == "ack":
        addr = resolve_addr(explicit=a.addr, project_root=a.root, config_path=a.config)
        ok, note = ack_message(bus_dir, addr, a.id)
        print(note, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if a.cmd == "unhold":
        from_addr = resolve_addr(explicit=a.from_addr, project_root=a.root, config_path=a.config)
        ok, note = unhold_message(bus_dir, from_addr, a.id)
        print(note, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2

    if a.cmd == "board":
        from_addr = resolve_addr(explicit=a.from_addr, project_root=a.root, config_path=a.config)
        return cmd_board(bus_dir, from_addr)

    if a.cmd == "claim":
        addr = resolve_addr(explicit=a.addr, project_root=a.root, config_path=a.config)
        sub_flag = is_subagent(no_claim=a.no_claim)
        st, rec = check_or_claim_owner(bus_dir, addr, cli=a.cli, claim=True, force=a.force, subagent=sub_flag)
        if st == "subagent":
            print(f"subagent skipped ownership claim for {addr}")
            return 0
        if st == "collision":
            print(f"COLLISION: {addr} held by live {rec.get('cli')}@{rec.get('host')} pid={rec.get('pid')}", file=sys.stderr)
            return 2
        print(f"{st}: {addr} ({rec.get('cli')}@{rec.get('host')} pid={rec.get('pid')})")
        return 0

    if a.cmd == "release":
        addr = resolve_addr(explicit=a.addr, project_root=a.root, config_path=a.config)
        ok, note = release_owner(bus_dir, addr, force=a.force)
        print(note, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 2

    if a.cmd == "hook":
        return run_hook(
            bus_dir, a.agent, a.event, explicit_addr=a.addr,
            project_root=a.root, config_path=a.config, state_dir=a.state_dir, no_claim=a.no_claim,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
