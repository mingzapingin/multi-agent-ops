#!/usr/bin/env python3
"""Sync key-protection rules, global instructions, bus hooks, and git-safety guards across Claude, Codex, and Antigravity.

  sync_agents.py [--dry-run] [--quiet] [--home DIR] [--services FILE] [--config FILE]

Every changed file is backed up first (<file>.bak-<timestamp>) and keeps its permissions. Nothing here opens a key file.
Exit 0 = nothing to change or changes written; 2 = a file could not be updated.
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
import _common as C  # noqa: E402


def write(path, new, dry, quiet, changed):
    path = Path(path)
    old = path.read_text() if path.exists() else ""
    if old == new:
        return
    changed.append(str(path))
    if dry:
        print(f"--- would change {path}")
        sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), new.splitlines(True), str(path), "new"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    keep = C.mode(path) if path.exists() else 0o600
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
    if not quiet:
        print(f"updated {path}")


def _claude_has_hook(entries, cmd):
    for item in entries:
        if not isinstance(item, dict):
            continue
        for h in item.get("hooks", []):
            if isinstance(h, dict) and h.get("command") == cmd:
                return True
    return False


def sync_claude(plan, targets):
    p = C.claude_settings(plan.home)
    s = C.load_json(p)
    deny = s.setdefault("permissions", {}).setdefault("deny", [])
    for t in targets:
        for r in C.claude_obsolete_rules(t):
            while r in deny:
                deny.remove(r)
        for r in C.claude_rules(t):
            if r not in deny:
                deny.append(r)
    for tp in C.toolkit_paths(plan.config_file):
        r = f"Edit(/{tp}/**)" if tp.is_dir() else f"Edit(/{tp})"
        if r not in deny:
            deny.append(r)
    hooks = s.setdefault("hooks", {})
    for ev, cmd in (("SessionStart", C.claude_bus_start_cmd(plan.config_file)),
                    ("UserPromptSubmit", C.claude_bus_prompt_cmd(plan.config_file))):
        entries = hooks.setdefault(ev, [])
        if not _claude_has_hook(entries, cmd):
            entries.append({"matcher": "", "hooks": [{"type": "command", "command": cmd}]})
    return p, json.dumps(s, indent=2, ensure_ascii=False) + "\n"


def _set_top(top, key, value):
    for i, l in enumerate(top):
        if re.match(rf"\s*{re.escape(key)}\s*=", l):
            top[i] = f"{key} = {value}"
            return
    j = len(top)
    while j > 0 and not top[j - 1].strip():
        j -= 1
    top.insert(j, f"{key} = {value}")


def _own_profile(section):
    return section.startswith((f"[permissions.{C.PROFILE}]", f"[permissions.{C.PROFILE}."))


def sync_codex(plan, targets):
    p = C.codex_config(plan.home)
    text = p.read_text() if p.exists() else ""
    if not C.balanced(text, C.TOML_BEGIN, C.TOML_END, exact=False):
        raise ValueError(f"unpaired multi-agent-ops markers in {p}; fix them by hand")
    lines, skip = [], False
    for l in text.splitlines():
        if l.startswith(C.TOML_BEGIN):
            skip = True
            continue
        if l.startswith(C.TOML_END):
            skip = False
            continue
        if not skip:
            lines.append(l)
    kept, sep_extra, section = [], [], None
    for l in lines:
        s = l.strip()
        if s.startswith("["):
            section = s
            if _own_profile(s) or s == "[shell_environment_policy]":
                while kept and kept[-1].strip().startswith("#"):
                    kept.pop()
                continue
        owned = section is not None and (_own_profile(section) or section == "[shell_environment_policy]")
        if owned:
            if section == "[shell_environment_policy]" and s and not s.startswith("#") \
                    and not s.startswith("ignore_default_excludes"):
                sep_extra.append(l)
            continue
        kept.append(l)
    first = next((i for i, l in enumerate(kept) if l.strip().startswith("[")), len(kept))
    top, rest = kept[:first], kept[first:]
    _set_top(top, "approvals_reviewer", '"user"')
    _set_top(top, "default_permissions", f'"{C.PROFILE}"')
    body = "\n".join(top + rest).rstrip("\n")
    block = [C.TOML_BEGIN + " (multi-agent-ops/core/bin/sync_agents.py; edit core/services.yaml, then rerun sync)",
             "[shell_environment_policy]", *sep_extra, "ignore_default_excludes = false", "",
             f"[permissions.{C.PROFILE}.filesystem]", '":root" = "read"', '":tmpdir" = "write"',
             '":slash_tmp" = "write"']
    block += [f'{C.toml_str(t["abs"])} = "deny"' for t in targets]
    block += [f'{C.toml_str(tp)} = "read"' for tp in C.toolkit_paths(plan.config_file)]
    block += ["", f'[permissions.{C.PROFILE}.filesystem.":workspace_roots"]', '"." = "write"', C.TOML_END]
    new = (body + "\n\n" if body else "") + "\n".join(block) + "\n"
    tomllib.loads(new)
    return p, new


def sync_agy(plan, targets):
    p = C.agy_settings(plan.home)
    s = C.load_json(p)
    s["allowNonWorkspaceAccess"] = False
    perm = s.setdefault("permissions", {})
    allow = perm.get("allow", [])
    safe = C.agy_safe_commands(plan.config_file)
    removed = [a for a in allow if C.agy_unsafe_allow(a, safe)]
    if allow:
        perm["allow"] = [a for a in allow if a not in removed]
    deny = perm.setdefault("deny", [])
    for t in targets:
        r = f"read_file({t['abs']})"
        if r not in deny:
            deny.append(r)
    return p, json.dumps(s, indent=2, ensure_ascii=False) + "\n", removed


def sync_agy_hooks(plan):
    p = C.agy_hooks_json(plan.home)
    h = C.load_json(p)
    h[C.AGY_SESSION_START_HOOK_NAME] = {
        "SessionStart": [
            {
                "type": "command",
                "command": C.agy_audit_cmd(plan.config_file),
                "timeout": 20,
            }
        ]
    }
    h[C.AGY_BUS_HOOK_NAME] = {
        "SessionStart": [
            {
                "type": "command",
                "command": C.agy_bus_start_cmd(plan.config_file),
                "timeout": 5,
            }
        ],
        "PreInvocation": [
            {
                "type": "command",
                "command": C.agy_bus_preinv_cmd(plan.config_file),
                "timeout": 5,
            }
        ],
    }
    return p, json.dumps(h, indent=2, ensure_ascii=False) + "\n"


def sync_codex_rules(plan):
    return C.codex_git_rules(plan.home), C.CODEX_GIT_SAFETY_CONTENT


def _strip_md_block(text, begin, end):
    if not C.balanced(text, begin, end):
        raise ValueError("unpaired multi-agent-ops markers; fix them by hand")
    out, skip = [], False
    for l in text.splitlines():
        if l.strip() == begin:
            skip = True
            continue
        if l.strip() == end:
            skip = False
            continue
        if not skip:
            out.append(l)
    return "\n".join(out)


def md_blocks(agent_rules_text, ops_rules_text):
    return (f"{C.MD_BEGIN}\n{agent_rules_text.rstrip()}\n{C.MD_END}",
            f"{C.RULES_MD_BEGIN}\n{ops_rules_text.rstrip()}\n{C.RULES_MD_END}")


def sync_md(path, agent_rules_text, ops_rules_text):
    path = Path(path)
    old = path.read_text() if path.exists() else ""
    stripped = _strip_md_block(old, C.MD_BEGIN, C.MD_END)
    stripped = _strip_md_block(stripped, C.RULES_MD_BEGIN, C.RULES_MD_END)
    body = stripped.rstrip("\n")
    blocks = "\n\n".join(md_blocks(agent_rules_text, ops_rules_text)) + "\n"
    return path, (body + "\n\n" + blocks) if body else blocks


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="show the diffs, write nothing")
    ap.add_argument("--quiet", action="store_true", help="print only changes and problems (for hooks)")
    ap.add_argument("--home", help="home folder to act on (tests use a fake one)")
    ap.add_argument("--services", help="services file (default: core/services.yaml)")
    ap.add_argument("--config", help="config file (default: config.yaml)")
    a = ap.parse_args()
    plan = C.Plan(a.services, a.home, a.config)
    targets = plan.targets(include_discovered=True)
    changed, failed = [], []
    for name, fn in (("claude", sync_claude), ("codex", sync_codex)):
        try:
            p, new = fn(plan, targets)
            write(p, new, a.dry_run, a.quiet, changed)
        except Exception as e:
            failed.append(f"{name}: {type(e).__name__}: {e}")
    try:
        p, new, removed = sync_agy(plan, targets)
        write(p, new, a.dry_run, a.quiet, changed)
        if removed:
            print(f"antigravity: {'would remove' if a.dry_run else 'removed'} from auto-allow (not on the safe list; "
                  f"see agy_safe_commands in config.yaml): {', '.join(map(str, removed))}")
    except Exception as e:
        failed.append(f"antigravity: {type(e).__name__}: {e}")
    for name, fn in (("antigravity-hooks", sync_agy_hooks), ("codex-rules", sync_codex_rules)):
        try:
            p, new = fn(plan)
            write(p, new, a.dry_run, a.quiet, changed)
        except Exception as e:
            failed.append(f"{name}: {type(e).__name__}: {e}")
    agent_rules_text = C.AGENT_RULES.read_text()
    ops_rules_text = C.OPS_RULES.read_text()
    for md in (C.codex_agents_md(plan.home), C.agy_rules_md(plan.home)):
        try:
            p, new = sync_md(md, agent_rules_text, ops_rules_text)
            write(p, new, a.dry_run, a.quiet, changed)
        except Exception as e:
            failed.append(f"{md.name}: {type(e).__name__}: {e}")
    if (C.codex_agents_md(plan.home).parent / "AGENTS.override.md").exists():
        print("WARN ~/.codex/AGENTS.override.md exists: Codex reads it instead of AGENTS.md")
    new_keys = [t for t in targets if t["label"].startswith("discovered")]
    for t in new_keys:
        print(f"protected an unregistered key: {t['tilde']} - add an entry to core/services.yaml")
    for f in failed:
        print(f"FAIL {f}")
    if changed and not a.dry_run and not a.quiet:
        print("restart open Claude, Codex, and Antigravity sessions to load the new settings")
    if not a.quiet and not changed and not failed:
        print("all agents already in step with services.yaml")
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
