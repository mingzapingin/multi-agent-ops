#!/usr/bin/env python3
"""Read-only MCP audit across every repo in mcp/repos.yaml and all 3 agents (Claude, Antigravity, Codex).

  check_mcp.py [--quiet] [--home DIR] [--root DIR] [--repos FILE] [--servers FILE]

Exit 0 all OK, 1 warnings only, 2 at least one FAIL.
"""
import argparse
import glob
import sys
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _mcp as M  # noqa: E402

RES = []


def rep(level, area, msg):
    RES.append((level, area, msg))


def check_repo(reg, row):
    d, tag, sid = reg.repo_dir(row), row["path"], reg.primary_id
    if not d.is_dir():
        rep("WARN", "repo", f"{tag}: folder not found (update repos.yaml)")
        return
    try:
        mcp = M.load_json(d / ".mcp.json")
    except Exception as e:
        rep("FAIL", "repo", f"{tag}: .mcp.json does not parse ({type(e).__name__})")
        return
    servers = mcp.get("mcpServers", {})
    for s in M.suspicious(mcp):
        rep("FAIL", "repo", f"{tag}: {s}")
    want = reg.server_mode(row) in ("shared", "own")
    have = sid in servers
    if want != have:
        rep("FAIL", "repo", f"{tag}: {sid} {'missing' if want else 'present'}")
    elif want:
        exp = reg.claude_entry(row)
        got = servers[sid]
        bad = [k for k in exp if got.get(k) != exp[k]]
        rep("FAIL" if bad else "OK", "repo", f"{tag}: {sid} entry" + (f" differs in {bad}" if bad else ""))
    agf = d / reg.primary["antigravity"]["workspace_file"]
    try:
        ag = M.load_json(agf)
    except Exception as e:
        ag = {}
        rep("FAIL", "agy", f"{tag}: {agf.name} does not parse ({type(e).__name__})")
    for s in M.suspicious(ag):
        rep("FAIL", "agy", f"{tag}: .agents/mcp_config.json {s}")
    a_want = M.agy_on(row)
    a_have = sid in ag.get("mcpServers", {})
    if a_want != a_have:
        rep("FAIL", "agy", f"{tag}: Antigravity {sid} {'missing' if a_want else 'present'}")
    elif a_want:
        exp, got = reg.agy_entry(row), ag["mcpServers"][sid]
        bad = sorted(k for k in set(exp) | set(got) if got.get(k) != exp.get(k))
        rep("FAIL" if bad else "OK", "agy", f"{tag}: Antigravity {sid} entry" + (f" differs in {bad}" if bad else ""))
    st = M.load_json(d / ".claude" / "settings.json")
    lo = M.load_json(d / ".claude" / "settings.local.json")
    if want:
        on = sid in st.get("enabledMcpjsonServers", []) + lo.get("enabledMcpjsonServers", [])
        rep("OK" if on else "FAIL", "repo", f"{tag}: {sid} switched on by name")
    want_t, prefixes = reg.tool_rules()
    for nm, s in (("settings.json", st), ("settings.local.json", lo)):
        for tier in ("allow", "ask"):
            loose = [r for r in s.get("permissions", {}).get(tier, [])
                     if M.governed(r, prefixes) and r not in want_t["allow"]]
            if loose:
                rep("WARN", "tools", f"{tag}: {nm} {tier} {loose} goes beyond allow list")
        if s.get("enableAllProjectMcpServers"):
            rep("FAIL", "repo", f"{tag}: enableAllProjectMcpServers in {nm}")
    if row["literature"] == "sealed":
        deny = st.get("permissions", {}).get("deny", [])
        miss = [r for r in reg.literature_rules() if r not in deny]
        rep("FAIL" if miss else "OK", "sealed", f"{tag}: claude literature denied"
            + (f"; missing {miss} - run mcp_setup.py {tag} --apply" if miss else ""))
        rep("FAIL" if servers else "OK", "sealed", f"{tag}: .mcp.json servers: {sorted(servers) or 'none'} (want none)")
        if a_want:
            rep("FAIL", "sealed", f"{tag}: antigravity \"yes\" is forbidden in a sealed repo")
        if ag.get("mcpServers"):
            rep("FAIL", "sealed", f"{tag}: .agents/mcp_config.json defines servers {list(ag['mcpServers'])} in a sealed repo")
        else:
            rep("OK", "sealed", f"{tag}: antigravity no workspace MCP servers")
        cx_repo = d / ".codex" / "config.toml"
        if cx_repo.exists():
            try:
                cxd = tomllib.loads(cx_repo.read_text())
                cx_mcp = list(cxd.get("mcp_servers", {}))
                # Unset means on: Codex serves cached web results by default.
                cx_web = cxd.get("web_search") != "disabled"
                if cx_mcp or cx_web:
                    rep("FAIL", "sealed", f"{tag}: .codex/config.toml allows mcp={cx_mcp} web_search={cx_web} in a sealed repo")
                else:
                    rep("OK", "sealed", f"{tag}: codex workspace config has no MCP/web search")
            except Exception as e:
                rep("FAIL", "sealed", f"{tag}: .codex/config.toml does not parse ({type(e).__name__})")
        else:
            rep("FAIL", "sealed", f"{tag}: codex web search is on by default and .codex/config.toml does not disable it"
                f" - run mcp_setup.py {tag} --apply")


def check_unregistered(reg):
    known = {(reg.root / r["path"]).resolve() for r in reg.repos}
    for name, depth in ((".mcp.json", 1), (".agents/mcp_config.json", 2)):
        for pat in ("*/", "*/*/", "*/*/*/"):
            for f in glob.glob(str(reg.root / (pat + name))):
                d = Path(f).parents[depth - 1]
                if d.resolve() not in known:
                    rep("WARN", "repo", f"{d}: has {name} but no row in repos.yaml")


def report_extra(area, label, tier, extra, tiers):
    if not extra:
        return
    harmless = [r for r in extra if tier == "deny" or M.stricter(r, tier, tiers)]
    loose = [r for r in extra if r not in harmless]
    if harmless:
        rep("WARN", area, f"{label} has overridden rules (mcp_setup.py --user --apply tidies): {harmless}")
    if loose:
        rep("FAIL", area, f"{label} has unlisted rules: {loose}")


def check_tools(reg, home):
    cp = home / ".claude" / "settings.json"
    if cp.exists():
        perms = M.load_json(cp).get("permissions", {})
        want, prefixes = reg.tool_rules()
        for tier, level in (("deny", "FAIL"), ("ask", "FAIL"), ("allow", "WARN")):
            have = perms.get(tier, [])
            miss = [r for r in want[tier] if r not in have]
            rep(level if miss else "OK", "tools", f"claude {tier}: {len(want[tier]) - len(miss)}/{len(want[tier])}")
            extra = [r for r in have if M.governed(r, prefixes) and r not in want[tier]]
            report_extra("tools", f"claude {tier}", tier, extra, want)
        miss = [r for r in reg.claude_denies() if r not in perms.get("deny", [])]
        rep("FAIL" if miss else "OK", "tools", "claude: running the bridge or a headers helper by hand denied"
            + (f"; missing {miss}" if miss else ""))
    agy = home / ".gemini" / "antigravity-cli" / "settings.json"
    if agy.exists():
        perms = M.load_json(agy).get("permissions", {})
        for tier, rules in reg.agy_rules().items():
            have = perms.get(tier, [])
            miss = [r for r in rules if r not in have]
            level = "WARN" if tier == "allow" else "FAIL"
            rep(level if miss else "OK", "agy", f"{tier}: {len(rules) - len(miss)}/{len(rules)} rules")
            extra = [r for r in have if M.agy_governed(r, reg.primary_id) and r not in rules]
            report_extra("agy", tier, tier, extra, reg.agy_rules())


def check_helpers(reg):
    for path, pin in reg.all_helpers().items():
        why = M.helper_problem(path, pin)
        if why:
            rep("WARN" if why == "not found" else "FAIL", "helper", f"{path}: {why}")
        elif pin is None:
            rep("WARN", "helper", f"{path}: not pinned; after reviewing it add helper_sha256: {M.sha256(path)}")
        else:
            rep("OK", "helper", f"{path}: matches helper_sha256")


def check_agents(reg, home):
    cj = M.load_json(home / ".claude.json")
    user = list(cj.get("mcpServers", {}))
    rep("FAIL" if reg.primary_id in user else ("WARN" if user else "OK"), "claude", f"user-scope MCP: {user or 'none'}")
    cx = home / ".codex" / "config.toml"
    if cx.exists():
        got = list(tomllib.loads(cx.read_text()).get("mcp_servers", {}))
        rep("FAIL" if got else "OK", "codex", f"global MCP servers: {got or 'none'}")
    ag = home / ".gemini" / "config" / "mcp_config.json"
    if ag.exists():
        got = list(M.load_json(ag).get("mcpServers", {}))
        rep("FAIL" if got else "OK", "agy", f"global MCP servers: {got or 'none'}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--home")
    ap.add_argument("--root")
    ap.add_argument("--repos")
    ap.add_argument("--servers")
    a = ap.parse_args()
    RES.clear()
    reg = M.Registry(a.servers, a.repos, a.root)
    home = Path(a.home) if a.home else Path.home()
    for row in reg.repos:
        check_repo(reg, row)
    check_unregistered(reg)
    check_tools(reg, home)
    check_helpers(reg)
    check_agents(reg, home)
    bad = [r for r in RES if r[0] != "OK"]
    for level, area, msg in RES:
        if level != "OK" or not a.quiet:
            print(f"{level:4} {area:6} {msg}")
    n_fail = sum(r[0] == "FAIL" for r in RES)
    if bad or not a.quiet:
        print(f"multi-agent-ops/mcp check: {len(RES) - len(bad)} OK, {len(bad) - n_fail} WARN, {n_fail} FAIL")
    return 2 if n_fail else (1 if bad else 0)


if __name__ == "__main__":
    sys.exit(main())
