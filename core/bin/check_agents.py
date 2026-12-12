#!/usr/bin/env python3
"""Read-only audit: verify key protection, synced rules, bus hooks, and git-safety guards across Claude, Codex, and Antigravity.

  check_agents.py [--quiet] [--home DIR] [--services FILE] [--config FILE]

Key files are only stat()ed (exists, mode); contents are never opened.
Exit 0 all OK, 1 warnings only, 2 at least one FAIL.
"""
import argparse
import json
import sys
import tomllib
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _common as C  # noqa: E402
import sync_agents as S  # noqa: E402  (its sync_* functions only compute the wanted content; nothing is written here)

RES = []


def rep(level, area, msg):
    RES.append((level, area, msg))


def check_keys(plan):
    reg = plan.registered_files()
    for s in plan.services:
        f = plan.expand(s["key_file"])
        if not f.exists():
            rep("WARN", "keys", f"{s['id']}: {s['key_file']} not found (update core/services.yaml)")
            continue
        m = C.mode(f)
        rep("OK" if m & 0o077 == 0 else "WARN", "keys", f"{s['id']}: file mode {m:o} (want 600)")
        if f.parent.parent == plan.home / ".config":
            d = C.mode(f.parent)
            rep("OK" if d & 0o077 == 0 else "WARN", "keys",
                f"{s['id']}: folder {plan.tilde(f.parent)} mode {d:o} (want 700)")
    for f in plan.discovered():
        if f not in reg:
            rep("WARN", "keys", f"key-like file not in services.yaml: {plan.tilde(f)}")


def check_claude(plan, targets):
    p = C.claude_settings(plan.home)
    if not p.exists():
        rep("WARN", "claude", f"{p} not found (Claude not set up for this home?)")
        return
    s = C.load_json(p)
    deny = s.get("permissions", {}).get("deny", [])
    for t in targets:
        ok = C.claude_read_covers(deny, plan.home, t["abs"], t["is_dir"])
        rep("OK" if ok else "FAIL", "claude", f"Read denied: {t['tilde']}" + ("" if ok else " - run sync_agents.py"))
    want = json.loads(S.sync_claude(plan, targets)[1])["permissions"]["deny"]
    miss = [r for r in want if r not in deny]
    rep("FAIL" if miss else "OK", "claude", "full deny list present (Read, Edit, Bash)"
        + (f"; missing {miss} - run sync_agents.py" if miss else ""))
    ch = s.get("hooks", {})

    def _has(ev, cmd):
        return any(isinstance(h, dict) and h.get("command") == cmd
                   for it in ch.get(ev, []) if isinstance(it, dict)
                   for h in it.get("hooks", []))

    ok_cb = (_has("SessionStart", C.claude_bus_start_cmd(plan.config_file))
             and _has("UserPromptSubmit", C.claude_bus_prompt_cmd(plan.config_file)))
    rep("OK" if ok_cb else "WARN", "claude", f"bus hooks (SessionStart + UserPromptSubmit) in {plan.tilde(p)}"
        + ("" if ok_cb else " - run sync_agents.py"))


def check_codex(plan, targets):
    p = C.codex_config(plan.home)
    if not p.exists():
        rep("WARN", "codex", f"{p} not found (Codex not set up for this home?)")
        return
    try:
        c = C.load_toml(p)
    except Exception as e:
        rep("FAIL", "codex", f"config.toml does not parse: {type(e).__name__}")
        return
    rv = c.get("approvals_reviewer", "user")
    rep("OK" if rv == "user" else "FAIL", "codex", f"approvals_reviewer = {rv} (want user)")
    dp = c.get("default_permissions")
    rep("OK" if dp == C.PROFILE else "FAIL", "codex", f"default_permissions = {dp} (want {C.PROFILE})")
    if c.get("sandbox_mode"):
        rep("FAIL", "codex", "sandbox_mode is set: conflicts with permission profiles (remove it)")
    env = c.get("shell_environment_policy", {})
    ok = env.get("ignore_default_excludes") is False
    rep("OK" if ok else "FAIL", "codex", "token-named env vars dropped (ignore_default_excludes = false)")
    fs = c.get("permissions", {}).get(C.PROFILE, {}).get("filesystem", {})
    denied = [Path(k) for k, v in fs.items() if v == "deny" and not k.startswith(":")]
    for t in targets:
        ok = C.covered(t["abs"], denied)
        rep("OK" if ok else "FAIL", "codex", f"sandbox denies: {t['tilde']}" + ("" if ok else " - run sync_agents.py"))
    try:
        same = tomllib.loads(S.sync_codex(plan, targets)[1]) == c
        rep("OK" if same else "FAIL", "codex", "managed settings unchanged" + ("" if same else " - review, then run sync_agents.py"))
    except Exception as e:
        rep("FAIL", "codex", f"managed block cannot be rebuilt: {type(e).__name__}: {e}")
    rp = C.codex_git_rules(plan.home)
    ok_r = rp.exists() and rp.read_text() == C.CODEX_GIT_SAFETY_CONTENT
    rep("OK" if ok_r else "WARN", "codex", f"git-safety rules in {plan.tilde(rp)}"
        + ("" if ok_r else " - run sync_agents.py"))


def check_agy(plan, targets):
    p = C.agy_settings(plan.home)
    if not p.exists():
        rep("WARN", "agy", f"{p} not found (Antigravity not set up for this home?)")
        return
    s = C.load_json(p)
    nw = s.get("allowNonWorkspaceAccess", False)
    rep("OK" if nw is False else "FAIL", "agy", f"allowNonWorkspaceAccess = {nw} (want false)")
    perm = s.get("permissions", {})
    safe = C.agy_safe_commands(plan.config_file)
    unsafe = [a for a in perm.get("allow", []) if C.agy_unsafe_allow(a, safe)]
    rep("OK" if not unsafe else "FAIL", "agy",
        "only safe-listed commands auto-allowed" if not unsafe else f"auto-allowed but not on the safe list: {unsafe}")
    denied = [Path(r[len("read_file("):-1]) for r in perm.get("deny", []) if r.startswith("read_file(")]
    for t in targets:
        ok = C.covered(t["abs"], denied)
        rep("OK" if ok else "FAIL", "agy", f"read_file denied: {t['tilde']}" + ("" if ok else " - run sync_agents.py"))
    hp = C.agy_hooks_json(plan.home)
    ok_h = ok_bus = False
    if hp.exists():
        try:
            all_h = C.load_json(hp)
            hd = all_h.get(C.AGY_SESSION_START_HOOK_NAME, {})
            cmds = [x.get("command") for x in hd.get("SessionStart", []) if isinstance(x, dict)]
            ok_h = hd.get("enabled", True) is not False and C.agy_audit_cmd(plan.config_file) in cmds
            bd = all_h.get(C.AGY_BUS_HOOK_NAME, {})
            b_ss = [x.get("command") for x in bd.get("SessionStart", []) if isinstance(x, dict)]
            b_pi = [x.get("command") for x in bd.get("PreInvocation", []) if isinstance(x, dict)]
            ok_bus = (bd.get("enabled", True) is not False
                      and C.agy_bus_start_cmd(plan.config_file) in b_ss
                      and C.agy_bus_preinv_cmd(plan.config_file) in b_pi)
        except Exception:
            ok_h = ok_bus = False
    rep("OK" if ok_h else "WARN", "agy", f"SessionStart audit hook in {plan.tilde(hp)}"
        + ("" if ok_h else " - run sync_agents.py"))
    rep("OK" if ok_bus else "WARN", "agy", f"bus hooks (SessionStart + PreInvocation) in {plan.tilde(hp)}"
        + ("" if ok_bus else " - run sync_agents.py"))


def check_rules(plan):
    api, ops = S.md_blocks(C.AGENT_RULES.read_text(), C.OPS_RULES.read_text())
    for name, p in (("codex", C.codex_agents_md(plan.home)), ("agy", C.agy_rules_md(plan.home))):
        text = p.read_text() if p.exists() else ""
        for label, begin, block in (("AGENT-RULES", C.MD_BEGIN, api), ("RULES.md", C.RULES_MD_BEGIN, ops)):
            if begin not in text:
                rep("WARN", "rules", f"{name}: {plan.tilde(p)} carries no {label} - run sync_agents.py")
            elif text.count(begin) != 1 or block not in text:
                rep("FAIL", "rules", f"{name}: {plan.tilde(p)} differs from this repo's {label}: "
                    "review `git log -p core/` and the file, then run sync_agents.py")
            else:
                rep("OK", "rules", f"{name}: {plan.tilde(p)} carries {label} unchanged")
        if name == "agy" and p.exists():
            sz = len(text.encode("utf-8"))
            rep("OK" if sz < 24000 else "WARN", "rules", f"agy: {plan.tilde(p)} size {sz} bytes (< 24000 cap)")
    if (C.codex_agents_md(plan.home).parent / "AGENTS.override.md").exists():
        rep("WARN", "rules", "~/.codex/AGENTS.override.md exists: Codex ignores AGENTS.md")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--home")
    ap.add_argument("--services")
    ap.add_argument("--config")
    a = ap.parse_args()
    RES.clear()
    plan = C.Plan(a.services, a.home, a.config)
    targets = plan.targets(include_discovered=True)
    check_keys(plan)
    check_claude(plan, targets)
    check_codex(plan, targets)
    check_agy(plan, targets)
    check_rules(plan)
    bad = [r for r in RES if r[0] != "OK"]
    for level, area, msg in RES:
        if level != "OK" or not a.quiet:
            print(f"{level:4} {area:6} {msg}")
    n_fail = sum(r[0] == "FAIL" for r in RES)
    if bad or not a.quiet:
        print(f"multi-agent-ops/core check: {len(RES) - len(bad)} OK, {len(bad) - n_fail} WARN, {n_fail} FAIL")
    return 2 if n_fail else (1 if bad else 0)


if __name__ == "__main__":
    sys.exit(main())
