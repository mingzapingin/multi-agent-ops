#!/usr/bin/env python3
"""Configure per-repo MCP files and user-level tool tiers from mcp/repos.yaml and mcp/servers.yaml.

  mcp_setup.py <repo path> [--apply] [--settings-file NAME]
  mcp_setup.py --user [--apply] [--home DIR]
"""
import argparse
import datetime
import difflib
import json
import os
import re
import sys
import tempfile
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _mcp as M  # noqa: E402


def write(path, new, apply):
    path = Path(path)
    old = path.read_text() if path.exists() else ""
    if old == new:
        return False
    if not apply:
        print(f"--- would change {path}")
        sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), new.splitlines(True), str(path), "new"))
        return True
    path.parent.mkdir(parents=True, exist_ok=True)
    keep = path.stat().st_mode & 0o777 if path.exists() else 0o644
    if path.exists():
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        for n in range(100):
            suf = f"{stamp}-{n}" if n else stamp
            bak = path.with_name(path.name + f".bak-{suf}")
            try:
                fd_bak = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError(f"could not create unique backup for {path}")
        with os.fdopen(fd_bak, "w") as f:
            f.write(old)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    with os.fdopen(fd, "w") as f:
        f.write(new)
    os.chmod(tmp, keep)
    os.replace(tmp, path)
    print(f"updated {path}")
    return True


def dump(d):
    return json.dumps(d, indent=2, ensure_ascii=False) + "\n"


def write_json(path, d, apply):
    if Path(path).exists() and M.load_json(path) == d:
        return False
    return write(path, dump(d), apply)


def seal_codex(path, apply):
    """Codex searches the web by default (cached results), so a sealed repo must switch it off explicitly."""
    old = path.read_text() if path.exists() else ""
    if old and tomllib.loads(old).get("web_search") == "disabled":
        return False
    lines = old.splitlines()
    first = next((i for i, l in enumerate(lines) if l.strip().startswith("[")), len(lines))
    top = [l for l in lines[:first] if not re.match(r"\s*[\"']?web_search[\"']?\s*=", l)]
    new = "\n".join(['web_search = "disabled"', *top, *lines[first:]]) + "\n"
    if tomllib.loads(new).get("web_search") != "disabled":
        raise ValueError(f"could not set web_search in {path}")
    return write(path, new, apply)


def place_tiers(perms, want, governed):
    tier_of = {r: tier for tier, rules in want.items() for r in rules}
    for tier in ("allow", "ask", "deny"):
        cur = perms.get(tier, [])
        keep = [r for r in cur if not governed(r) or tier_of.get(r, "deny" if tier == "deny" else None) == tier]
        keep += [r for r in want[tier] if r not in keep]
        if keep or tier in perms:
            perms[tier] = keep


def user_tools(reg, home, apply):
    path = home / ".claude" / "settings.json"
    s = M.load_json(path)
    want, prefixes = reg.tool_rules()
    want["deny"] = want["deny"] + reg.claude_denies()
    place_tiers(s.setdefault("permissions", {}), want, lambda r: M.governed(r, prefixes))
    changed = write_json(path, s, apply)
    agy = home / ".gemini" / "antigravity-cli" / "settings.json"
    if agy.exists():
        s = M.load_json(agy)
        place_tiers(s.setdefault("permissions", {}), reg.agy_rules(), lambda r: M.agy_governed(r, reg.primary_id))
        changed |= write_json(agy, s, apply)
    if not changed:
        print("tool tiers already in step with servers.yaml")
    elif not apply:
        print("dry run: nothing written (rerun with --apply)")
    else:
        print("restart open Claude and Antigravity sessions to pick up the new rules")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", nargs="?")
    ap.add_argument("--user", action="store_true")
    ap.add_argument("--home")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--settings-file", choices=("settings.json", "settings.local.json"))
    ap.add_argument("--root")
    ap.add_argument("--repos")
    ap.add_argument("--servers")
    a = ap.parse_args()
    reg = M.Registry(a.servers, a.repos, a.root)
    if a.user == bool(a.repo):
        ap.error("give either a repo or --user")
    if a.user:
        return user_tools(reg, Path(a.home) if a.home else Path.home(), a.apply)
    row = reg.row(a.repo)
    if row is None:
        print(f"refused: {a.repo} has no row in repos.yaml")
        return 2
    d = reg.repo_dir(row)
    if not d.is_dir():
        print(f"refused: {d} is not a folder")
        return 2
    changed = False
    sid = reg.primary_id
    mcp_p, cl = d / ".mcp.json", d / ".claude"
    mcp = M.load_json(mcp_p)
    mode = reg.server_mode(row)
    if mode in ("shared", "own"):
        mcp.setdefault("mcpServers", {})[sid] = reg.claude_entry(row)
        changed |= write_json(mcp_p, mcp, a.apply)
        s = M.load_json(cl / "settings.json")
        en = s.setdefault("enabledMcpjsonServers", [])
        if sid not in en:
            en.append(sid)
        s.pop("enableAllProjectMcpServers", None)
        changed |= write_json(cl / "settings.json", s, a.apply)
    elif sid in mcp.get("mcpServers", {}):
        print(f"WARN {mcp_p} has a {sid} entry but the row says no")
    for name in ("settings.json", "settings.local.json"):
        p = cl / name
        s = M.load_json(p)
        if "enableAllProjectMcpServers" in s:
            s.pop("enableAllProjectMcpServers")
            changed |= write_json(p, s, a.apply)
    agf = d / reg.primary["antigravity"]["workspace_file"]
    if M.agy_on(row):
        if mode not in ("shared", "own"):
            print("refused: antigravity \"yes\" needs server shared or own in the row")
            return 2
        ag = M.load_json(agf)
        ag.setdefault("mcpServers", {})[sid] = reg.agy_entry(row)
        changed |= write_json(agf, ag, a.apply)
    elif sid in M.load_json(agf).get("mcpServers", {}):
        print(f"WARN {agf} has a {sid} entry but the row does not say antigravity \"yes\"")
    if row["literature"] == "sealed":
        rules = reg.literature_rules()
        target = cl / (a.settings_file or "settings.json")
        s = M.load_json(target)
        deny = s.setdefault("permissions", {}).setdefault("deny", [])
        deny += [r for r in rules if r not in deny]
        changed |= write_json(target, s, a.apply)
        changed |= seal_codex(d / ".codex" / "config.toml", a.apply)
        for f in (mcp_p, agf):
            extra = sorted(M.load_json(f).get("mcpServers", {}))
            if extra:
                print(f"WARN {f} defines MCP servers {extra} in a sealed repo: remove them (check_mcp.py fails until then)")
    if not changed:
        print(f"{row['path']}: already in step with repos.yaml")
    elif not a.apply:
        print("dry run: nothing written (rerun with --apply)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
