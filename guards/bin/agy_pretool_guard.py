#!/usr/bin/env python3
"""PreToolUse hook for repo-level git-safety denies in Antigravity and Claude Code (stdlib-only, Python 3.6+).

  agy_pretool_guard.py [--profile common|worktrees] [--format agy|claude]

Reads the PreToolUse JSON payload from stdin.
- Forbidden git command: prints a deny decision in the format of the calling agent.
- Otherwise: `{"decision": "ask"}` for Antigravity ("ask", not "allow", respects the user's "Always Allow" cache while
  keeping prompts on file-printing commands); nothing for Claude Code (its normal permission flow applies).

Two layers: text patterns, then a small shell tokenizer that reads the real git subcommand and flags (quotes, `-C dir`,
redirections, `bash -c`, flag clusters and abbreviated flags). This stops accidents and simple evasions. It cannot
see through encoded commands or scripts: the git hook floor (git_guard.sh) and an OS sandbox are the real boundary.
"""
import argparse
import json
import os
import re
import sys

sys.dont_write_bytecode = True

SECRET_CMD_RULES = [
    ("secret-credentials",
     re.compile(r"(?:credentials\.env|\.config/[^/\s\"']+/credentials|\.claude/\.credentials\.json)", re.IGNORECASE),
     "accessing credentials files in shell commands is denied by API-key policy."),
    ("secret-dotenv",
     re.compile(r"(?:^|[\s/\"'=])\.env(?=$|[\s\"'|;&>])"),
     "accessing .env files in shell commands is denied by API-key policy."),
    ("secret-ssh-gnupg",
     re.compile(r"(?:^|[\s/\"'=])\.(?:ssh|gnupg)(?=$|[/\s\"'|;&>])"),
     "accessing ~/.ssh or ~/.gnupg in shell commands is denied by API-key policy."),
    ("secret-agent-login",
     re.compile(r"(?:\.codex/auth\.json|antigravity-oauth-token|\.config/antigravity)", re.IGNORECASE),
     "accessing AI agent login files in shell commands is denied by API-key policy."),
    ("secret-envvar",
     re.compile(r"(?:_API_KEY|_SECRET|_PASSWORD)"),
     "referencing *_API_KEY*, *_SECRET*, or *_PASSWORD* in shell commands is denied by API-key policy."),
]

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
    "common": SECRET_CMD_RULES + COMMON_GIT_RULES,
    "worktrees": SECRET_CMD_RULES + COMMON_GIT_RULES + WORKTREE_RULES,
}
WHY = {name: why for name, _, why in PROFILES["worktrees"]}
WHY["git-alias"] = "defining a git alias can hide a forbidden git command."
WHY["git-unreadable"] = "this git command cannot be checked (variable, substitution or unbalanced quote); write it out plainly."

SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env",
                  "--attr-source", "--exec-path"}
COMMIT_VALUE_LETTERS = "mFCct"   # these take the rest of the cluster, or the next word, as their value
COMMIT_ATTACHED_LETTERS = "uS"   # optional value, attached only
MAX_DEPTH = 5


HEREDOC = re.compile(r"(?P<line>[^\n]*?)<<-?[ \t]*(?P<q>['\"]?)(?P<tag>\w+)(?P=q)(?P<tail>[^\n]*)\n(?P<body>.*?)\n?[ \t]*(?P=tag)(?=[ \t]*(?:\n|\)|$))",
                     re.DOTALL)


def split_heredocs(cmd):
    """Return (command without here-document bodies, bodies that are fed to a shell)."""
    scripts = []

    def cut(m):
        if re.search(r"(?:^|[\s;|&(/])(?:ba|z|da|k)?sh\b", m.group("line") + " " + m.group("tail")):
            scripts.append(m.group("body"))
        return m.group("line") + m.group("tail") + "\n"

    return HEREDOC.sub(cut, cmd), scripts


class Word(object):
    __slots__ = ("text", "dynamic", "subs")

    def __init__(self):
        self.text, self.dynamic, self.subs = "", False, []


def tokenize(s):
    """Split a shell command into Word objects and operator strings. Returns None if a quote is never closed."""
    out, cur, i, n = [], None, 0, len(s)

    def flush():
        if cur is not None:
            out.append(cur)

    while i < n:
        c = s[i]
        if c in " \t\r":
            flush(); cur = None; i += 1
            continue
        if c in "\n;|&(){}`" and not (c in "{}" and cur is not None):
            flush(); cur = None
            out.append(";"); i += 1
            continue
        if c in "<>":
            # `2>&1`: a purely numeric word directly before a redirection is a file descriptor, not an argument.
            if cur is not None and not cur.text.isdigit():
                out.append(cur)
            cur = None
            j = i
            while j < n and s[j] in "<>&|":
                j += 1
            out.append(">"); i = j
            continue
        if cur is None:
            if c == "#":
                while i < n and s[i] != "\n":
                    i += 1
                continue
            cur = Word()
        if c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                return None
            cur.text += s[i + 1:j]; i = j + 1
        elif c == '"':
            i += 1
            start = i
            while i < n and s[i] != '"':
                if s[i] == "\\" and i + 1 < n:
                    if s[i + 1] not in '"\\$`':
                        cur.text += "\\"
                    cur.text += s[i + 1]; i += 2
                    continue
                if s[i] in "$`":
                    cur.dynamic = True
                cur.text += s[i]; i += 1
            if i >= n:
                return None
            if "$(" in s[start:i] or "`" in s[start:i]:
                cur.subs += [x for x in re.split(r"\$\(|`|\)", s[start:i])[1:] if x.strip()]
            i += 1
        elif c == "\\":
            if i + 1 < n:
                cur.text += s[i + 1]
            i += 2
        else:
            if c in "$*?[":
                cur.dynamic = True
            cur.text += c; i += 1
    flush()
    # Drop redirections and their targets so `git 2>&1 stash` reads as `git stash`.
    clean, skip = [], False
    for t in out:
        if t == ">":
            skip = True
        elif skip and isinstance(t, Word):
            skip = False
        else:
            skip = False
            clean.append(t)
    return clean


def _commit_skips_hooks(args):
    i = 0
    while i < len(args):
        a = args[i].text
        if a == "--":
            return False
        if a.startswith("-") and not a.startswith("--"):
            for k, letter in enumerate(a[1:], 1):
                if letter == "n":
                    return True
                if letter in COMMIT_VALUE_LETTERS:
                    if k == len(a) - 1:
                        i += 1
                    break
                if letter in COMMIT_ATTACHED_LETTERS:
                    break
        elif a in ("--message", "--file", "--author", "--date", "--template", "--reuse-message", "--reedit-message"):
            i += 1
        i += 1
    return False


def _check_git(words, profile):
    """`words` are the words after `git`, up to the next shell separator."""
    i = 0
    while i < len(words) and words[i].text.startswith("-"):
        opt = words[i].text
        val = opt.split("=", 1)[1] if opt.startswith("--") and "=" in opt else None
        if val is None and opt in GIT_VALUE_OPTS:
            i += 1
            val = words[i].text if i < len(words) else ""
        if opt.split("=", 1)[0] in ("-c", "--config-env"):
            if i < len(words) and words[i].dynamic:
                return "git-unreadable"
            if (val or "").lower().startswith("alias."):
                return "git-alias"
        i += 1
    if i >= len(words):
        return None
    sub, args = words[i], words[i + 1:]
    if sub.dynamic:
        return "git-unreadable"
    name = sub.text
    if name in ("clean", "stash"):
        return "git-" + name
    if any(a.text.startswith("--no-v") and "--no-verify".startswith(a.text) for a in args):
        return "no-verify"
    if name == "commit" and _commit_skips_hooks(args):
        return "git-commit-n"
    if name == "config" and any(a.text.lower().startswith("alias.") for a in args) \
            and not any(a.text in ("--get", "get", "--unset", "unset") for a in args):
        return "git-alias"
    if profile == "worktrees":
        if name == "switch":
            return "git-switch"
        if name in ("checkout", "merge", "reset") and any(re.search(r"\bwt/", a.text) for a in args):
            return "git-wt-branch"
    return None


def _check_tokens(cmd, profile, depth=0):
    if depth > MAX_DEPTH:
        return "git-unreadable"
    cmd, scripts = split_heredocs(cmd)
    for body in scripts:
        hit = _check_tokens(body, profile, depth + 1)
        if hit:
            return hit
    toks = tokenize(cmd)
    if toks is None:
        return "git-unreadable" if re.search(r"\bgit\b", cmd) else None
    for i, t in enumerate(toks):
        if not isinstance(t, Word):
            continue
        for sname, spat, _ in SECRET_CMD_RULES:
            if spat.search(t.text):
                return sname
        if "hookspath" in t.text.lower():
            return "hooksPath"
        for sub in t.subs:
            hit = _check_tokens(sub, profile, depth + 1)
            if hit:
                return hit
        rest = []
        for w in toks[i + 1:]:
            if not isinstance(w, Word):
                break
            rest.append(w)
        base = os.path.basename(t.text)
        hit = None
        if base == "git":
            hit = _check_git(rest, profile)
        elif base in ("git-clean", "git-stash", "git-commit", "git-switch", "git-checkout", "git-merge", "git-reset"):
            sub = Word()
            sub.text = base[4:]
            hit = _check_git([sub] + rest, profile)
        elif t.dynamic and rest and rest[0].text in ("clean", "stash"):
            hit = "git-unreadable"
        elif base in SHELLS:
            for k, w in enumerate(rest[:-1]):
                if re.match(r"^-[a-z]*c[a-z]*$", w.text):
                    hit = _check_tokens(rest[k + 1].text, profile, depth + 1)
                    break
        elif base == "eval":
            hit = _check_tokens(" ".join(w.text for w in rest), profile, depth + 1)
        if hit:
            return hit
    return None


def check_command(cmd, profile="worktrees"):
    # Normalize backslash-newline shell continuations so split commands cannot slip past single-line regexes.
    norm = re.sub(r"\\\r?\n", " ", cmd)
    for name, pat, why in PROFILES[profile]:
        if pat.search(norm):
            return name, why
    # A real shell joins the two halves of a continuation with nothing in between.
    hit = _check_tokens(re.sub(r"\\\r?\n", "", cmd), profile)
    return (hit, WHY[hit]) if hit else (None, None)


def _command_from(payload):
    if not isinstance(payload, dict):
        return ""
    tc = payload.get("toolCall")
    args = tc.get("args") if isinstance(tc, dict) else payload.get("tool_input")
    if not isinstance(args, dict):
        return ""
    cmd = args.get("CommandLine") or args.get("command") or ""
    if isinstance(cmd, list):
        cmd = " ".join(str(x) for x in cmd)
    return cmd if isinstance(cmd, str) else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=sorted(PROFILES), default="worktrees")
    ap.add_argument("--format", choices=("agy", "claude"), default="agy")
    a = ap.parse_args()
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except Exception:
        payload = {}
    cmd = _command_from(payload)
    name, why = check_command(cmd, a.profile) if cmd else (None, None)
    reason = "Blocked by multi-agent-ops pretool guard ({}): {}".format(name, why)
    if a.format == "claude":
        if name:
            print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                     "permissionDecisionReason": reason}}))
    elif name:
        print(json.dumps({"decision": "deny", "reason": reason}))
    else:
        print(json.dumps({"decision": "ask"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
