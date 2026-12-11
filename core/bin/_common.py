"""Shared helpers for sync_agents.py and check_agents.py (multi-agent-ops/core).

Safety: nothing here opens a key file. Key files are only stat()ed (exists, mode) and found by directory listing.
"""
import glob
import json
import os
import re
import shlex
import tomllib
from pathlib import Path

import yaml

CORE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CORE_DIR.parent
DEFAULT_CONFIG = REPO_ROOT / "config.yaml"
DEFAULT_SERVICES = CORE_DIR / "services.yaml"
EXAMPLE_SERVICES = CORE_DIR / "services.example.yaml"
AGENT_RULES = CORE_DIR / "AGENT-RULES.md"
OPS_RULES = CORE_DIR / "RULES.md"

AGY_SESSION_START_SCRIPT = CORE_DIR / "bin" / "agy_session_start.py"
BUS_SCRIPT = REPO_ROOT / "bus" / "bin" / "bus.py"
AGY_SESSION_START_HOOK_NAME = "multi-agent-ops-audit"
AGY_BUS_HOOK_NAME = "multi-agent-ops-bus"

TOML_BEGIN = "# BEGIN multi-agent-ops/core managed block"
TOML_END = "# END multi-agent-ops/core managed block"
MD_BEGIN = "<!-- BEGIN multi-agent-ops/agent-rules managed block -->"
MD_END = "<!-- END multi-agent-ops/agent-rules managed block -->"
RULES_MD_BEGIN = "<!-- BEGIN multi-agent-ops/rules managed block -->"
RULES_MD_END = "<!-- END multi-agent-ops/rules managed block -->"

CODEX_GIT_SAFETY_CONTENT = """# Managed by multi-agent-ops/core/bin/sync_agents.py (do not edit by hand)
# Forbidden-only git-safety prefix rules (never add allow rules for file-printing commands).
prefix_rule(
    pattern = ["git", "clean"],
    decision = "forbidden",
    justification = "Blocked by multi-agent-ops git safety: git clean can delete untracked/ignored data.",
)
prefix_rule(
    pattern = ["git", "stash"],
    decision = "forbidden",
    justification = "Blocked by multi-agent-ops git safety: git stash can sweep away untracked/ignored files.",
)
prefix_rule(
    pattern = ["git", "switch"],
    decision = "forbidden",
    justification = "Blocked by multi-agent-ops git safety: never switch to a task worktree branch in the main tree.",
)
"""

# Commands that print or copy file contents: never auto-allowed in Antigravity.
READERS = {"cat", "head", "tail", "less", "more", "grep", "egrep", "rg", "strings", "xxd", "od", "base64",
           "cp", "rsync", "scp", "sed", "awk", "python", "python3", "*"}

PROFILE = "lab"


def load_ops_config(config_file=None):
    p = Path(config_file) if config_file else DEFAULT_CONFIG
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text()) or {}


def python_bin(config_file=None):
    cfg = load_ops_config(config_file)
    return str(cfg.get("python_bin") or "python3")


def hook_cmd(script_path, extra_args="", config_file=None):
    py = python_bin(config_file)
    base = f"{shlex.quote(py)} {shlex.quote(str(script_path))}" if py else shlex.quote(str(script_path))
    return f"{base} {extra_args}".strip()


def claude_bus_start_cmd(config_file=None):
    return hook_cmd(BUS_SCRIPT, "hook --agent claude --event SessionStart", config_file)


def claude_bus_prompt_cmd(config_file=None):
    return hook_cmd(BUS_SCRIPT, "hook --agent claude --event UserPromptSubmit", config_file)


def agy_audit_cmd(config_file=None):
    return hook_cmd(AGY_SESSION_START_SCRIPT, "", config_file)


def agy_bus_start_cmd(config_file=None):
    return hook_cmd(BUS_SCRIPT, "hook --agent agy --event SessionStart", config_file)


def agy_bus_preinv_cmd(config_file=None):
    return hook_cmd(BUS_SCRIPT, "hook --agent agy --event PreInvocation", config_file)


class Plan:
    """services.yaml, with paths expanded against a home folder (--home lets tests use a fake home)."""

    def __init__(self, services_file=None, home=None, config_file=None):
        sf = Path(services_file) if services_file else DEFAULT_SERVICES
        if not sf.exists():
            raise FileNotFoundError(
                f"{sf} not found (copy {EXAMPLE_SERVICES} to {DEFAULT_SERVICES} first, or pass --services)"
            )
        self.services_file = sf
        self.config_file = config_file
        data = yaml.safe_load(self.services_file.read_text()) or {}
        raw_home = home or data.get("home") or "~"
        self.home = Path(os.path.expanduser(str(raw_home))).resolve()
        self.services = data.get("services", [])
        self.protected = data.get("protected_paths", [])
        self.discover = data.get("discover", [])

    def expand(self, p):
        return self.home / p[2:] if p.startswith("~/") else Path(p)

    def tilde(self, ab):
        ab = Path(ab)
        try:
            return "~/" + str(ab.relative_to(self.home))
        except ValueError:
            return str(ab)

    def discovered(self):
        found = set()
        for pat in self.discover:
            found.update(Path(x) for x in glob.glob(str(self.expand(pat))))
        return sorted(found)

    def registered_files(self):
        return {self.expand(s["key_file"]) for s in self.services}

    def targets(self, include_discovered=True):
        out, seen = [], set()

        def add(label, ab, is_dir):
            ab = Path(ab)
            if ab in seen:
                return
            seen.add(ab)
            out.append({"label": label, "abs": ab, "tilde": self.tilde(ab), "is_dir": is_dir})

        def add_key(label, kf):
            if kf.parent.parent == self.home / ".config":
                add(label, kf.parent, True)
            else:
                add(label, kf, False)

        for s in self.services:
            add_key(s["id"], self.expand(s["key_file"]))
        for p in self.protected:
            ab = self.expand(p.rstrip("/"))
            add("protected", ab, p.endswith("/") or ab.is_dir())
        if include_discovered:
            for f in self.discovered():
                if not covered(f, [t["abs"] for t in out]):
                    add_key("discovered (not in services.yaml)", f)
        return out


def covered(path, deny_paths):
    path = Path(path)
    for d in deny_paths:
        d = Path(d)
        if path == d or d in path.parents:
            return True
    return False


# ---- agent config locations (relative to home) ----
def claude_settings(home):
    return Path(home) / ".claude" / "settings.json"


def codex_config(home):
    return Path(home) / ".codex" / "config.toml"


def codex_agents_md(home):
    return Path(home) / ".codex" / "AGENTS.md"


def codex_git_rules(home):
    return Path(home) / ".codex" / "rules" / "multi_agent_git_safety.rules"


def agy_settings(home):
    return Path(home) / ".gemini" / "antigravity-cli" / "settings.json"


def agy_hooks_json(home):
    return Path(home) / ".gemini" / "config" / "hooks.json"


def agy_rules_md(home):
    return Path(home) / ".gemini" / "GEMINI.md"


# ---- Claude rule syntax ----
def claude_rules(t):
    tl = t["tilde"]
    rel = tl[2:] if tl.startswith("~/") else tl
    if t["is_dir"]:
        rules = [f"Read({tl}/**)", f"Edit({tl}/**)"]
    else:
        rules = [f"Read({tl})", f"Edit({tl})"]
    rules.append(f"Bash(*{rel}*)" if "/" in rel else f"Bash(*/{rel}*)")
    return rules


def _glob_to_re(pat):
    out, i = "", 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out += "(?:.*/)?"; i += 3
        elif pat.startswith("**", i):
            out += ".*"; i += 2
        elif pat[i] == "*":
            out += "[^/]*"; i += 1
        elif pat[i] == "?":
            out += "[^/]"; i += 1
        else:
            out += re.escape(pat[i]); i += 1
    return re.compile("^" + out + "$")


def claude_read_covers(deny_rules, home, path, is_dir):
    probe = str(Path(path) / "any-file-name") if is_dir else str(path)
    for r in deny_rules:
        m = re.fullmatch(r"Read\((.+)\)", r)
        if not m:
            continue
        pat = m.group(1)
        if pat.startswith("~/"):
            pat = str(Path(home) / pat[2:])
        if _glob_to_re(pat).match(probe):
            return True
    return False


def agy_reader(rule):
    m = re.fullmatch(r"command\((?:regex:)?(\S+)[^)]*\)", rule.strip())
    return bool(m) and m.group(1) in READERS


def load_json(p):
    p = Path(p)
    if not p.exists() or not p.read_text().strip():
        return {}
    return json.loads(p.read_text())


def load_toml(p):
    p = Path(p)
    return tomllib.loads(p.read_text()) if p.exists() else {}


def mode(p):
    return os.stat(p).st_mode & 0o777
