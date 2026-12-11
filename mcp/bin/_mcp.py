"""Shared code for mcp_setup.py, check_mcp.py, and stdio_http_bridge.py (multi-agent-ops/mcp).

No secrets are read here: .mcp.json holds an address and helper path; helpers are only hashed, never executed by audits.
"""
import hashlib
import json
import os
import re
from pathlib import Path

import yaml

MCP_DIR = Path(__file__).resolve().parent.parent
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{32,}")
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
            if not isinstance(v, str) or k.endswith(("url", "headersHelper", "command")) or v.startswith("/"):
                continue
            if TOKEN_RE.search(v):
                out.append(f"{name}: value of '{k}' looks like a key")
    return out


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()
