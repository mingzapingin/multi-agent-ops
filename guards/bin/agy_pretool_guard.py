#!/usr/bin/env python3
"""Antigravity PreToolUse hook for repo-level git-safety denies (stdlib-only).

Reads Antigravity's camelCase PreToolUse JSON payload from stdin.
- If a run_command CommandLine matches a forbidden git-safety pattern, emits:
    {"decision": "deny", "reason": "..."}
- Otherwise emits:
    {"decision": "ask"}
  Returning "ask" (not "allow") respects the user's "Always Allow" cache while preserving prompts on file-printing
  commands (cat, head, python3, ...) removed from permissions.allow by sync_agents.py.
"""
import argparse
import json
import re
import sys

sys.dont_write_bytecode = True

COMMON_GIT_RULES = [
    ("git-clean", re.compile(r"\bgit\b[^\n;|&]*\bclean\b"),
     "git clean can delete untracked and ignored data directories."),
    ("git-stash", re.compile(r"\bgit\b[^\n;|&]*\bstash\b"),
     "git stash can sweep away untracked and ignored files."),
    ("no-verify", re.compile(r"--no-verify\b"),
     "--no-verify bypasses git_guard hooks."),
    ("git-commit-n", re.compile(r"\bgit\b[^\n;|&]*\bcommit\b[^\n;|&]*\s-(?:n|an|na|sn|ns|amn|anm|man|mna|nam|nma)(?=\s|$)"),
     "git commit -n bypasses git_guard hooks."),
    ("hooksPath", re.compile(r"hookspath", re.IGNORECASE),
     "modifying or referencing hooksPath is blocked by git-safety policy."),
]

WORKTREE_RULES = [
    ("git-switch", re.compile(r"\bgit\b[^\n;|&]*\bswitch\b"),
     "git switch is blocked in worktree-managed repos (use worktree_merge.sh; never switch to wt/* in main tree)."),
    ("git-wt-branch", re.compile(r"\bgit\b[^\n;|&]*\b(?:checkout|merge|reset)\b[^\n;|&]*\bwt/"),
     "git checkout/merge/reset naming a wt/* branch is blocked (use worktree_merge.sh)."),
]

PROFILES = {
    "common": COMMON_GIT_RULES,
    "worktrees": COMMON_GIT_RULES + WORKTREE_RULES,
}


def check_command(cmd, profile="worktrees"):
    # Normalize backslash-newline shell continuations so split commands cannot slip past single-line regexes.
    norm = re.sub(r"\\\r?\n", " ", cmd)
    for name, pat, why in PROFILES[profile]:
        if pat.search(norm):
            return name, why
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=sorted(PROFILES), default="worktrees")
    a = ap.parse_args()
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        print(json.dumps({"decision": "ask"}))
        return 0
    tc = payload.get("toolCall") or {}
    args = tc.get("args") or {}
    cmd = args.get("CommandLine") or args.get("command") or ""
    if isinstance(cmd, str) and cmd:
        name, why = check_command(cmd, a.profile)
        if name:
            print(json.dumps({
                "decision": "deny",
                "reason": f"Blocked by multi-agent-ops git-safety guard ({name}): {why}",
            }))
            return 0
    print(json.dumps({"decision": "ask"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
