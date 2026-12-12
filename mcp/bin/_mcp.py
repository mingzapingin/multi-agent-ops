"""Shared code for mcp_setup.py, check_mcp.py, and stdio_http_bridge.py (multi-agent-ops/mcp).

No secrets are read here: .mcp.json holds an address and helper path; helpers are only hashed, never executed by audits.
"""
import hashlib
import json
import os
import re
import urllib.parse
from pathlib import Path

import yaml

MCP_DIR = Path(__file__).resolve().parent.parent
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{32,}")
KEY_NAME_RE = re.compile(r"(api[_-]?key|access[_-]?key|token|secret|passw(or)?d|auth|signature|credential)", re.I)
INLINE_KEY_RE = re.compile(r"(api[_-]?key|token|secret|passw(or)?d)\s*[=:]\s*\S+|\bBearer\s+\S+", re.I)
BRIDGE_NAME = "stdio_http_bridge"
BRIDGE_CLAUDE_DENY = f"Bash(*{BRIDGE_NAME}*)"
BRIDGE_AGY_DENIES = [
    f"command(regex:.*{BRIDGE_NAME}.*)",
    f"command(regex:.* .*{BRIDGE_NAME}.*)",
    f"command(regex:.* .* .*{BRIDGE_NAME}.*)",
]


def stricter(rule, tier, tiers):
    order = ["allow", "ask", "deny"]
    return any(rule in tiers.get(t, []) for t in order[order.index(tier) + 1:])


class Registry:
    def __init__(self, servers=None, repos=None, root=None):
        sp = Path(servers) if servers else (MCP_DIR / "servers.yaml")
        rp = Path(repos) if repos else (MCP_DIR / "repos.yaml")
        s = yaml.safe_load(sp.read_text()) or {}
        r = yaml.safe_load(rp.read_text()) or {}
        self.servers = {x["id"]: x for x in s.get("servers", [])}
        raw_root = root or r.get("root") or "~"
        self.root = Path(os.path.expanduser(str(raw_root))).resolve()
        self.primary_id = r.get("primary_server") or next(
            (k for k, v in self.servers.items() if v.get("scope") == "project"), None
        )
        self.repos = r.get("repos", [])

    @property
    def primary(self):
        return self.servers[self.primary_id]

    def row(self, path):
        p = Path(os.path.expanduser(str(path)))
        p = p if p.is_absolute() else self.root / p
        for row in self.repos:
            if (self.root / row["path"]).resolve() == p.resolve():
                return row
        return None

    def repo_dir(self, row):
        return self.root / row["path"]

    def server_mode(self, row):
        return row.get("server") or row.get(self.primary_id) or "no"

    def helper_for(self, row):
        return row.get("helper") or self.primary["helper"]

    def helpers(self):
        """{resolved helper path: pinned sha256 or None} for the primary server and every per-repo helper."""
        out = {resolve(self.primary["helper"]): self.primary.get("helper_sha256")} if self.primary.get("helper") else {}
        for r in self.repos:
            if r.get("helper"):
                h = resolve(r["helper"])
                out[h] = r["helper_sha256"] if "helper_sha256" in r else out.get(h)
        return out

    def all_helpers(self):
        out = {resolve(s["helper"]): s.get("helper_sha256") for s in self.servers.values() if s.get("helper")}
        out.update(self.helpers())
        return out

    def helper_names(self):
        """File names to deny: as written in the registry and after following symlinks."""
        raw = [s["helper"] for s in self.servers.values() if s.get("helper")] + [r["helper"] for r in self.repos if r.get("helper")]
        return sorted({n for h in raw for n in (Path(h).name, resolve(h).name)})

    def claude_denies(self):
        """The bridge and the helpers print or send keys: agents never run or edit them by hand."""
        return [BRIDGE_CLAUDE_DENY] + [f"Bash(*{n}*)" for n in self.helper_names()] \
            + [f"Edit(/{h})" for h in sorted(self.all_helpers())]

    def literature_rules(self):
        return [s["tool_prefix"] for s in self.servers.values() if s.get("kind") == "literature"]

    def tool_rules(self):
        out, prefixes = {"allow": [], "ask": [], "deny": []}, []
        for s in self.servers.values():
            if "tools" in s:
                prefixes.append(s["tool_prefix"])
                for tier in out:
                    out[tier] += [f"{s['tool_prefix']}__{t}" for t in s["tools"].get(tier, [])]
        return out, prefixes

    def agy_entry(self, row):
        srv = self.primary
        ag = srv["antigravity"]
        args = [ag["bridge"], "--server", self.primary_id]
        if row.get("helper"):
            args += ["--helper", row["helper"]]
        return {"command": ag["python"], "args": args, "enabledTools": srv["tools"]["allow"] + srv["tools"]["ask"]}

    def agy_rules(self):
        srv = self.primary
        fmt = srv["antigravity"]["rule"]
        out = {t: [fmt.format(tool=x) for x in srv["tools"].get(t, [])] for t in ("allow", "ask", "deny")}
        out["deny"] += BRIDGE_AGY_DENIES
        for n in map(re.escape, self.helper_names()):
            out["deny"] += [f"command(regex:.*{n}.*)", f"command(regex:.* .*{n}.*)", f"command(regex:.* .* .*{n}.*)"]
        return out

    def claude_entry(self, row):
        srv = self.primary
        return {"type": srv["transport"], "url": srv["url"], "headersHelper": self.helper_for(row)}


def governed(rule, prefixes):
    return any(rule == p or rule.startswith(p + "__") for p in prefixes)


def agy_on(row):
    return row.get("antigravity") in ("yes", True)


def agy_governed(rule, server_id):
    return rule.startswith(f"mcp({server_id}/") or rule in (f"mcp({server_id})", "mcp(*)")


def load_json(p):
    p = Path(p)
    if not p.exists() or not p.read_text().strip():
        return {}
    return json.loads(p.read_text())


def resolve(p):
    return Path(os.path.expanduser(str(p))).resolve()


def helper_problem(path, pinned):
    """Why this headers helper must not be trusted, or None."""
    path = Path(path)
    if not path.is_file():
        return "not found"
    st = path.stat()
    if st.st_uid not in (os.geteuid(), 0):
        return "belongs to another user"
    if st.st_mode & 0o022:
        return "writable by group or others"
    if pinned is not None and sha256(path) != str(pinned).lower():
        return "content differs from helper_sha256"
    return None


def url_problem(url):
    """Why this URL looks like it carries a key, or None. Never returns the value itself."""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return "cannot be parsed"
    if "@" in u.netloc:
        return "carries a user name or password"
    for k, v in urllib.parse.parse_qsl(u.query) + urllib.parse.parse_qsl(u.fragment):
        if v and (KEY_NAME_RE.search(k) or TOKEN_RE.search(v)):
            return f"carries a key-like parameter '{k}'"
    for seg in u.path.split("/"):
        if TOKEN_RE.search(seg) and re.search(r"[0-9]", seg) and re.search(r"[A-Za-z]", seg):
            return "has a key-like path segment"
    return None


def strings(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from ((k + "." + kk, vv) for kk, vv in strings(v)) if isinstance(v, (dict, list)) else [(k, v)]
    elif isinstance(o, list):
        for v in o:
            yield from strings(v) if isinstance(v, (dict, list)) else [("", v)]


def suspicious(mcp):
    out = []
    for name, cfg in mcp.get("mcpServers", {}).items():
        if "headers" in cfg:
            out.append(f"{name}: inline 'headers' (use headersHelper so no key sits in the file)")
        if "env" in cfg:
            out.append(f"{name}: 'env' block (keys must not sit in the file)")
        for k, v in strings(cfg):
            if not isinstance(v, str):
                continue
            if re.match(r"^[a-z][a-z0-9+.-]*://", v, re.I):
                why = url_problem(v)
                if why:
                    out.append(f"{name}: '{k}' {why}")
                continue
            if INLINE_KEY_RE.search(v):
                out.append(f"{name}: value of '{k}' looks like a key")
                continue
            if v.startswith(("/", "~/")) and os.path.exists(os.path.expanduser(v)):
                continue
            if k.endswith("headersHelper") or (v.startswith("/") and v.count("/") > 1 and " " not in v):
                continue
            if TOKEN_RE.search(v):
                out.append(f"{name}: value of '{k}' looks like a key")
    return out


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()
