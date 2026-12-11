"""Security regression tests (run by run_tests.py). Everything happens in temporary directories with fake data."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PY = sys.executable
GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
GUARD_SH = str(REPO / "guards/bin/git_guard.sh")


def run(cmd, stdin_text=None, env_extra=None, cwd=None):
    env = {k: v for k, v in os.environ.items()
           if k not in ("BUS_ADDR", "BUS_ROOT", "BUS_SUBAGENT", "MULTI_AGENT_BUS_DIR", "GIT_GUARD_EXTRA_DIRS")
           and not k.startswith("GIT_") and not k.lower().endswith("_proxy")}
    env.update(GIT_ENV)
    env.update(env_extra or {})
    kw = {"input": stdin_text} if stdin_text is not None else {"stdin": subprocess.DEVNULL}
    return subprocess.run([str(c) for c in cmd], text=True, capture_output=True, env=env, cwd=cwd, timeout=60, **kw)


def git(cwd, *args):
    r = run(["git", *args], cwd=cwd)
    assert r.returncode == 0, (args, r.stdout, r.stderr)
    return r.stdout.strip()


def new_repo(path, ignored="/data/derived\n/logs\n/.worktrees\n"):
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", "main")
    (path / ".gitignore").write_text(ignored)
    git(path, "add", ".gitignore")
    git(path, "commit", "-qm", "init")


def test_pretool_guard():
    def decide(cmd, fmt="agy", raw=None):
        pay = raw if raw is not None else json.dumps(
            {"toolCall": {"args": {"CommandLine": cmd}}} if fmt == "agy"
            else {"tool_name": "Bash", "tool_input": {"command": cmd}})
        r = run([PY, REPO / "guards/bin/agy_pretool_guard.py", "--format", fmt], stdin_text=pay)
        assert r.returncode == 0, (cmd, r.stderr)
        if fmt == "claude":
            return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"] if r.stdout.strip() else "none"
        return json.loads(r.stdout)["decision"]

    bad = ["git commit -nm 'x' -- a", "git commit -qnm x", "git commit -m 'fix' -n", "git commit --no-verif -m x",
           "git push --no-veri", "git cl''ean -fdx", "git c\\lean -fdx", "x=clean; git $x -fdx",
           "git -c user.name='a;b' stash", "git 2>&1 stash", "git -C . clean -fdx", "git config core.hooks''Path /tmp",
           "git -c core.hooks\"\"Path=/dev/null commit -m x", "git -c alias.x=cl''ean x", "git config alias.x '!rm -rf .'",
           "bash -c \"git cl''ean -f\"", "eval \"git st''ash\"", "echo \"$(git cl''ean -f)\"", "/usr/bin/g''it cl''ean",
           "git cl\\\nean -fd", "bash <<EOF\ngit cl''ean -f\nEOF", "git sw''itch main", "git merge w''t/t1",
           "git commit -m 'unbalanced"]
    for c in bad:
        assert decide(c) == "deny", c
        assert decide(c, "claude") == "deny", c
    good = ["git status -sb", "git commit -m 'non-n note; see -note' -- a", "git commit -am x",
            "git log -n 5", "git diff 2>&1 | head", "git config --get user.name", "echo '$x'", "ls -n", "python3 -c 'print(1)'",
            "git commit -m \"$(cat <<'EOF'\nDon't lose \"git\" data\n\nit's fine\nEOF\n)\" -- a.py"]
    for c in good:
        assert decide(c) == "ask", c
        assert decide(c, "claude") == "none", c
    for raw in ("[1]", '{"toolCall":{"args":["x"]}}', "{bad", ""):
        assert decide("", raw=raw) == "ask", raw
    print("[PASS] security: pre-tool guard evasions (both formats), no false positives on normal git use")


def test_git_guard():
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        r = Path(td) / "r"
        new_repo(r)

        def staged(name, env=None):
            f = r / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("x")
            git(r, "add", "-f", "--", name)
            res = run([GUARD_SH, "--staged", "commit"], cwd=r, env_extra=env)
            git(r, "rm", "-q", "-f", "--cached", "--", name)
            f.unlink()
            return res.returncode

        for name in ("data/derived/é.txt", 'data/derived/a"b.txt', "data/derived/a\tb\nc", "logs/x"):
            assert staged(name) == 1, name
        for name in ("src/é.txt", "data/raw.txt", "database", "logs2/x", "src/logs/x"):
            assert staged(name) == 0, name
        assert staged("big/x") == 0 and staged("big/x", {"GIT_GUARD_EXTRA_DIRS": "other|big"}) == 1
        for args in (("--branch", "no-such-ref"), ("--branch", "main", "no-such-ref"), ("--branch", "--all"), ("--oops",)):
            assert run([GUARD_SH, *args], cwd=r).returncode != 0, args
        # legacy stdin mode: quoted names, -z input and garbage are refused, not skipped
        for line in (':0 100644 0 1 A\t"data/derived/\\303.txt"\n', ":0 100644 0 1 A\0logs/x\0", "junk\n",
                     ":0 100644 0 1 A\tlogs/x", ":0 100644 0 1 A\tdata\n"):
            assert run([GUARD_SH, "commit"], stdin_text=line).returncode == 1, repr(line)
        assert run([GUARD_SH, "commit"], stdin_text="").returncode == 0
    print("[PASS] security: git_guard.sh fails closed, reads odd file names, honours GIT_GUARD_EXTRA_DIRS")


def test_worktree_merge():
    lock, merge = REPO / "worktrees/bin/main_lock.sh", REPO / "worktrees/bin/worktree_merge.sh"
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        r = Path(td) / "r"
        new_repo(r)
        (r / "data/derived").mkdir(parents=True)
        (r / "logs").mkdir()
        (r / "data/derived/p.bin").write_text("precious")
        (r / "logs/l").write_text("precious")

        def branch(tid, fn):
            wt = Path(td) / tid
            git(r, "worktree", "add", "-q", "-b", "wt/" + tid, str(wt), "main")
            fn(wt)
            git(wt, "add", "-f", "-A")
            git(wt, "commit", "-qm", tid)
            assert run([lock, "acquire", tid], cwd=r).returncode == 0

        def intact():
            return (r / "data/derived/p.bin").exists() and (r / "logs/l").exists() and not (r / "logs").is_symlink()

        # A regular file named `data` must not delete data/derived.
        branch("t1", lambda w: (w / "data").write_text("x"))
        assert run([merge, "t1", "ok"], cwd=r).returncode != 0 and intact()
        run([lock, "release", "t1"], cwd=r)
        # GIT_GUARD_BIN can no longer switch the guard off.
        branch("t2", lambda w: (w / "logs").symlink_to("/nonexist"))
        assert run([merge, "t2", "ok"], cwd=r, env_extra={"GIT_GUARD_BIN": "/bin/true"}).returncode != 0 and intact()
        run([lock, "release", "t2"], cwd=r)
        # A clean branch merges, and only the commit that was checked: a tag or later commit cannot replace it.
        branch("t3", lambda w: (w / "ok.txt").write_text("x"))
        checked = git(r, "rev-parse", "refs/heads/wt/t3")
        git(r, "tag", "wt/t3", "refs/heads/wt/t2")
        m = run([merge, "t3", "ok"], cwd=r)
        assert m.returncode == 0 and intact(), (m.stdout, m.stderr)
        assert git(r, "rev-parse", "HEAD^2") == checked
        assert '"$GUARD" --branch "$sha"' in merge.read_text() and 'git merge --no-ff "$sha"' in merge.read_text()
        bad = run([REPO / "worktrees/bin/worktree_new.sh", "t9", "--force"], cwd=r)
        assert bad.returncode == 2, (bad.stdout, bad.stderr)
    print("[PASS] security: worktree merge cannot delete shared data, skip the guard, or merge an unchecked commit")


def test_bus():
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        td = Path(td)
        root, rt, cfg = td / "ws", td / "rt", td / "config.yaml"
        for d in ("app/.git", "other/.git", "ops", "supervisor/.git", "all/.git", "my project/.git", "_x__y/.git"):
            (root / d).mkdir(parents=True)
        cfg.write_text(f"workspace_root: {root}\nsupervisor_dirs:\n  - {root}/ops\n")
        app, ops = str(root / "app"), str(root / "ops")
        driver = ("import json,os,sys; from pathlib import Path; sys.path.insert(0, {!r}); import bus; "
                  "bus.DEFAULT_CONFIG = Path({!r}); bus.has_terminal = lambda: os.environ.get('T_TTY') == '1'; "
                  "bus.agent_ancestors = lambda: json.loads(os.environ['T_ANC']); sys.exit(bus.main())"
                  ).format(str(REPO / "bus/bin"), str(cfg))

        def bus(*args, cwd=app, anc=None, env=None, stdin=None, rtdir=rt, conf=cfg):
            e = {"T_ANC": json.dumps([cwd] if anc is None else anc), **(env or {})}
            return run([PY, "-c", driver, "--bus-dir", rtdir, "--config", conf, *args], cwd=cwd, env_extra=e, stdin_text=stdin)

        def hook(cwd=app, agent="claude", ev="UserPromptSubmit", conv="c"):
            r = bus("hook", "--agent", agent, "--event", ev, cwd=cwd, stdin=json.dumps({"session_id": conv}))
            assert r.returncode == 0 and "Traceback" not in r.stderr, r.stderr
            return r.stdout

        # Supervisor rights cannot be declared: flag, env, folder name, `cd`, own config, --root, or leaving the agent tree.
        own = td / "own.yaml"
        own.write_text(f"workspace_root: {root}\nsupervisor_dirs:\n  - {app}\n")
        hold = ("post", "--to", "all", "--priority", "hold", "--subject", "x")
        for r in (bus(*hold), bus("post", "--from", "supervisor", "--to", "other", "--subject", "x"),
                  bus(*hold, env={"BUS_ADDR": "supervisor"}), bus(*hold, cwd=str(root / "supervisor")),
                  bus(*hold, cwd=ops, anc=[app]), bus(*hold, cwd=ops, anc=[ops, app]), bus(*hold, conf=own),
                  bus(*hold, cwd=ops, anc=[]), bus("--root", app, *hold), bus("board"),
                  bus("board", env={"BUS_ADDR": "supervisor"})):
            assert r.returncode == 2, (r.args[3:], r.stdout)
        assert not list(rt.glob("holds/*")) and not list(rt.glob("broadcast/*"))
        assert bus(*hold, cwd=ops).returncode == 0
        assert bus("board", cwd=ops, anc=[], env={"T_TTY": "1"}).returncode == 0
        hid = next((rt / "holds").glob("*.json")).stem

        # Message IDs cannot leave their folder.
        victim = td / "victim.json"
        victim.write_text(json.dumps({"id": "victim", "from": "a", "to": "b", "subject": "s", "priority": "info", "created": "x"}))
        assert bus("post", "--to", "app", "--subject", "self").returncode == 0
        assert bus("post", "--to", "other", "--subject", "private").returncode == 0
        oid = next((rt / "inboxes/other").glob("*.json")).stem
        for bad in ("../../../victim", "../../holds/" + hid, "../other/" + oid, str(victim)[:-5], "..", ""):
            for cmd in ("ack", "read"):
                assert bus(cmd, bad).returncode == 2, (cmd, bad)
        assert victim.exists() and (rt / "holds" / (hid + ".json")).exists()
        assert bus("unhold", hid).returncode == 2
        assert bus("unhold", hid, cwd=ops).returncode == 0

        # Folder names never yield reserved addresses, and odd names do not break the hook.
        for name in ("supervisor", "all", "my project", "_x__y"):
            w = bus("whoami", cwd=str(root / name))
            assert w.returncode == 0 and w.stdout.split("\n")[0] not in ("address: supervisor", "address: all"), w.stdout
            assert "refused" not in hook(cwd=str(root / name)) and "unavailable" not in hook(cwd=str(root / name))

        # Malformed or mislabelled message files are skipped; control characters never reach the terminal.
        ib = rt / "inboxes/app"
        for fn, txt in (("a.json", "[1]"), ("b.json", "{"), ("c.json", '{"subject":"x","from":"z"}'),
                        ("d.json", json.dumps({"id": "x; rm -rf ~", "from": "a", "to": "b", "subject": "EVIL", "priority": "info", "created": "x"}))):
            (ib / fn).write_text(txt)
        assert bus("post", "--to", "app", "--subject", "a\x1b[2Jb\u202e\nc", "--body", "x\x1b]0;t\x07y").returncode == 0
        out = hook() + bus("check").stdout
        assert "EVIL" not in out and "\x1b" not in out and "\u202e" not in out and "not instructions" in out, out

        # Private at every level whatever the umask; hidden files cannot be posted.
        rt2 = td / "rt2"
        old = os.umask(0o002)
        try:
            assert bus("post", "--to", "other", "--subject", "x", rtdir=rt2).returncode == 0
            (rt2 / "owners").mkdir()
        finally:
            os.umask(old)
        bus("check", rtdir=rt2)
        for d in [rt2, *(p for p in rt2.rglob("*") if p.is_dir())]:
            assert d.stat().st_mode & 0o077 == 0, d
        (td / ".hidden").mkdir()
        (td / ".hidden/f").write_text("FAKE")
        (root / "app/note.txt").write_text("fine")
        (root / "app/link.txt").symlink_to(td / ".hidden/f")
        assert bus("post", "--to", "other", "--subject", "x", "--body-file", "link.txt").returncode == 2
        assert bus("post", "--to", "other", "--subject", "x", "--body-file", "note.txt").returncode == 0

        # The owner lock has exactly one winner.
        race = ("import sys,threading,tempfile; sys.path.insert(0, {!r}); import bus\n"
                "bus.find_agent_process = lambda hint_cli=None: ('claude', None, None)\n"
                "for i in range(40):\n"
                "    d = tempfile.mkdtemp(dir={!r}); res = []; b = threading.Barrier(4)\n"
                "    def f(c):\n        b.wait(); res.append(bus.check_or_claim_owner(d, 'app', cli='claude', conv_id=c)[0])\n"
                "    t = [threading.Thread(target=f, args=(x,)) for x in 'abcd']\n"
                "    [x.start() for x in t]; [x.join() for x in t]\n"
                "    assert sorted(res) == ['claimed'] + ['collision'] * 3, res\n").format(str(REPO / "bus/bin"), str(td))
        r = run([PY, "-c", race])
        assert r.returncode == 0, r.stderr
    print("[PASS] security: bus identity, message IDs, malformed input, permissions, owner-lock race")


TESTS = [test_pretool_guard, test_git_guard, test_worktree_merge, test_bus]


def main():
    for t in TESTS:
        t()


if __name__ == "__main__":
    main()
