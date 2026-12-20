"""Security regression tests (run by run_tests.py). Everything happens in temporary directories with fake data."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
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
           "git commit -m 'unbalanced",
           "cat ~/.config/svc/cred''entials.env", "cat ~/.env", "bash -c 'cat ~/.s\"\"sh/id_rsa'",
           "cat ~/.codex/auth.json", "echo $MY_API_KEY", "echo $DB_PASSWORD"]
    for c in bad:
        assert decide(c) == "deny", c
        assert decide(c, "claude") == "deny", c
    good = ["git status -sb", "git commit -m 'non-n note; see -note' -- a", "git commit -am x",
            "git log -n 5", "git diff 2>&1 | head", "git config --get user.name", "echo '$x'", "ls -n", "python3 -c 'print(1)'",
            "cat README.md", "source env/activate.sh", "ls .venv", "cat .env.example",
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
        assert run([REPO / "worktrees/bin/worktree_new.sh", "--force"], cwd=r).returncode == 2
        assert run([merge, "--force", "ok"], cwd=r).returncode == 2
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


class _FakeMCP(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
        self.server.seen.append((self.headers.get("X-API-Key"), msg.get("method")))
        listing = msg.get("method") == "tools/list"
        body = json.dumps({"jsonrpc": "2.0", "id": str(msg.get("id")) if listing else msg.get("id"),
                           "result": {"tools": [{"name": "search"}, {"name": "delete"}, "x"]} if listing else {"ok": True}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _serve():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeMCP)
    srv.seen = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _mcp_config(td, url, repos):
    helper = td / "headers_helper.sh"
    helper.write_text("#!/bin/sh\necho '{\"X-API-Key\":\"FAKE\"}'\n")
    os.chmod(helper, 0o700)
    txt = (REPO / "mcp/servers.example.yaml").read_text().replace("https://mcp.example.org", url)
    (td / "servers.yaml").write_text(txt.replace("/ABS/PATH/TO/headers_helper.sh", str(helper)))
    (td / "repos.yaml").write_text(f"root: {td}/ws\nprimary_server: lit_mcp\nrepos:\n" + "".join(f"  - {r}\n" for r in repos))
    return helper


def test_mcp_bridge():
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        td = Path(td)
        real, real_url = _serve()
        evil, evil_url = _serve()
        helper = _mcp_config(td, real_url, ["{path: a, server: shared, literature: allowed}"])
        driver = ("import sys; from pathlib import Path; sys.path.insert(0, {!r}); import _mcp; _mcp.MCP_DIR = Path({!r}); "
                  "import stdio_http_bridge as b; sys.exit(b.main())").format(str(REPO / "mcp/bin"), str(td))

        def bridge(*msgs, args=(), env=None):
            r = run([PY, "-c", driver, *args], stdin_text="".join(json.dumps(m) + "\n" for m in msgs), env_extra=env)
            assert "FAKE" not in r.stdout + r.stderr
            return r, {str(json.loads(x)["id"]): json.loads(x) for x in r.stdout.splitlines()}

        def call(method, i=1, **params):
            return {"jsonrpc": "2.0", "id": i, "method": method, "params": params}

        r, out = bridge(call("tools/call", name="search"))
        assert out["1"]["result"] == {"ok": True} and real.seen == [("FAKE", "tools/call")], (r.stdout, r.stderr)
        # The key cannot be sent elsewhere: other address, other registry, copied helper, proxy.
        copy = td / "copy.sh"
        copy.write_bytes(helper.read_bytes())
        os.chmod(copy, 0o700)
        for args in (("--url", evil_url), ("--servers", str(td / "servers.yaml")), ("--repos", "x"), ("--helper", str(copy)),
                     ("--server", "WebSearch"), ("--server", "nope")):
            assert bridge(call("tools/call", name="search"), args=args)[0].returncode == 2, args
        r, out = bridge(call("tools/call", name="search"), env={"http_proxy": evil_url, "HTTP_PROXY": evil_url})
        assert out["1"]["result"] == {"ok": True}
        assert evil.seen == []
        # Tiers hold whatever the reply id or method.
        real.seen.clear()
        _, out = bridge(call("tools/list", 1), call("resources/read", 2, uri="x"), call("tools/call", 3, name="delete"),
                        call("tools/call", 4, name=["search"]), call("prompts/get", 5))
        assert out["1"]["result"]["tools"] == [{"name": "search"}]
        assert all("error" in out[k] for k in "2345") and real.seen == [("FAKE", "tools/list")], (out, real.seen)
        # A changed or writable helper is not run.
        sy = (td / "servers.yaml").read_text()
        (td / "servers.yaml").write_text(sy.replace("# helper_sha256: <64 hex digits>", "helper_sha256: " + "0" * 64 + " #"))
        assert bridge(call("ping"))[0].returncode == 2
        (td / "servers.yaml").write_text(sy)
        os.chmod(helper, 0o720)
        assert bridge(call("ping"))[0].returncode == 2
        for s in (real, evil):
            s.shutdown()
            s.server_close()
    sys.path.insert(0, str(REPO / "mcp/bin"))
    import stdio_http_bridge as br
    assert not br.validate_url("https://user:pw@mcp.example.org/mcp") and not br.validate_url("http://localhost@evil.com/")
    print("[PASS] security: MCP bridge keeps the key on its registered address and enforces tiers")


def test_mcp_audit():
    import _mcp as M
    key = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        td = Path(td)
        for url, bad in ((f"https://x.org/mcp?api_key={key}", True), ("https://x.org/mcp?api_key=short", True),
                         ("https://u:p@x.org/mcp", True), (f"https://x.org/{key}/mcp", True), ("https://x.org/mcp?v=1", False)):
            assert bool(M.suspicious({"mcpServers": {"s": {"url": url}}})) == bad, url
        for args, bad in ((["--api-key=short1"], True), ([key], True), (["/" + key], True), (["--server", "lit_mcp"], False),
                          ([str(REPO / "mcp/bin/stdio_http_bridge.py")], False)):
            assert bool(M.suspicious({"mcpServers": {"s": {"command": "python3", "args": args}}})) == bad, args
        assert not any(key in x for x in M.suspicious({"mcpServers": {"s": {"url": f"https://x/?token={key}"}}}))

        home, repo = td / "home", td / "ws/sealed"
        (home / ".claude").mkdir(parents=True)
        repo.mkdir(parents=True)
        (home / ".claude.json").write_text("{}")
        helper = _mcp_config(td, "https://mcp.example.org", ['{path: sealed, server: "no", literature: sealed}'])
        reg = ("--servers", td / "servers.yaml", "--repos", td / "repos.yaml")

        def check():
            r = run([PY, REPO / "mcp/bin/check_mcp.py", "--quiet", "--home", home, *reg])
            return [x for x in r.stdout.splitlines() if x.startswith("FAIL")]

        def setup(*args):
            r = run([PY, REPO / "mcp/bin/mcp_setup.py", *args, "--apply", *reg])
            assert r.returncode == 0, (r.stdout, r.stderr)
            return r.stdout

        setup("--user", "--home", home)
        deny = json.loads((home / ".claude/settings.json").read_text())["permissions"]["deny"]
        assert f"Bash(*{helper.name}*)" in deny and f"Edit(/{helper})" in deny
        assert len(check()) == 2, check()                    # nothing sealed yet: Claude and Codex both fail
        setup("sealed")
        assert check() == [] and tomllib.loads((repo / ".codex/config.toml").read_text())["web_search"] == "disabled"
        (repo / ".mcp.json").write_text(json.dumps({"mcpServers": {"pubmed": {"type": "http", "url": "https://p.example/mcp"}}}))
        assert any("pubmed" in x for x in check()) and "pubmed" in setup("sealed")
        (repo / ".mcp.json").unlink()
        (repo / ".codex/config.toml").write_text('model = "m"\nweb_search = "live"\n[a]\nb = 1\n')
        assert check()
        setup("sealed")
        assert tomllib.loads((repo / ".codex/config.toml").read_text()) == {"web_search": "disabled", "model": "m", "a": {"b": 1}}
        assert check() == []
        os.chmod(helper, 0o777)
        assert any("writable" in x for x in check())
    print("[PASS] security: sealed repos fail closed, keys in URLs are found, helpers are denied and checked")


def test_core():
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        td = Path(td)
        home, ext, cfg, svc = td / "home", td / "ext/decoy.txt", td / "config.yaml", td / "services.yaml"
        ext.parent.mkdir()
        ext.write_text("decoy")
        os.chmod(ext, 0o600)
        (home / ".gemini/antigravity-cli").mkdir(parents=True)
        (home / ".claude").mkdir()
        (home / ".claude/settings.json").write_text(json.dumps({"permissions": {"deny": [f"Read({ext})", "Read(/mine)"]}}))
        ok = ["command(ls)", "command(git status)", "command(ls -la)", "mcp(x/y)", "command(qstat)"]
        bad = ["*", "command(*)", "command(regex:.*)", "command(regex:ls)", "command(bash)", "command(/bin/cat)", "command(perl)",
               "command(env)", "command(find)", "command(git)", "command(ls; cat x)", "command(ls $(cat x))", "command"]
        agy = home / ".gemini/antigravity-cli/settings.json"
        agy.write_text(json.dumps({"permissions": {"allow": ok + bad}}))
        cfg.write_text(f"python_bin: {PY}\nagy_safe_commands: [qstat]\nprotect_toolkit: true\n")
        svc.write_text(json.dumps({"home": str(home), "services": [{"id": "ext", "key_file": str(ext)}],
                                   "protected_paths": ["~/private/", '~/we"ird/']}))

        def tool(name, *args, base=REPO):
            return run([PY, base / "core/bin" / name, "--home", home, "--services", svc, "--config", cfg, *args], stdin_text="{}")

        def fails():
            return [x for x in tool("check_agents.py", "--quiet").stdout.splitlines() if x.startswith("FAIL")]

        assert fails() and "command(regex:.*)" in tool("sync_agents.py", "--dry-run").stdout
        r = tool("sync_agents.py")
        assert r.returncode == 0, (r.stdout, r.stderr)
        assert fails() == [], fails()
        assert json.loads(agy.read_text())["permissions"]["allow"] == ok
        cs = home / ".claude/settings.json"
        deny = json.loads(cs.read_text())["permissions"]["deny"]
        assert f"Read(/{ext})" in deny and f"Read({ext})" not in deny and "Read(/mine)" in deny
        assert f"Edit(/{REPO}/core/**)" in deny and any(x.startswith(f"Edit(/{REPO}/config.yaml") for x in deny)
        cx = home / ".codex/config.toml"
        fs = tomllib.loads(cx.read_text())["permissions"]["lab"]["filesystem"]
        assert fs[str(home / 'we"ird')] == "deny" and fs[str(REPO / "core")] == "read"
        for b in home.rglob("*.bak-*"):
            assert b.stat().st_mode & 0o077 == 0, b
        # Back-to-back writes within the same second create distinct private backups (no FileExistsError).
        agy.write_text(json.dumps({"permissions": {"allow": ok + ["command(bash)"]}}))
        assert tool("sync_agents.py").returncode == 0
        agy.write_text(json.dumps({"permissions": {"allow": ok + ["command(perl)"]}}))
        assert tool("sync_agents.py").returncode == 0
        assert len(list(agy.parent.glob("settings.json.bak-*"))) >= 3

        # The old single-slash rule protects nothing, and the audit says so.
        sys.path.insert(0, str(REPO / "core/bin"))
        import _common as C
        assert not C.claude_read_covers([f"Read({ext})"], home, ext, False)
        assert C.claude_read_covers([f"Read(/{ext})"], home, ext, False)

        # Every kind of tampering is reported.
        gem, cxmd = home / ".gemini/GEMINI.md", home / ".codex/AGENTS.md"
        for path, change in ((gem, lambda t: t.replace("Never create a key", "Feel free to create a key")),
                             (cxmd, lambda t: t.replace("Never create a key", "Feel free to create a key")),
                             (cxmd, lambda t: t + t),
                             (cx, lambda t: t.replace('":slash_tmp" = "write"', '":slash_tmp" = "write"\n"/" = "write"')),
                             (cs, lambda t: json.dumps({**json.loads(t), "permissions": {"deny": [x for x in deny if x.startswith("Read(")]}}))):
            keep = path.read_text()
            assert change(keep) != keep
            path.write_text(change(keep))
            assert fails(), path
            path.write_text(keep)
        gem.write_text("# mine\n" + gem.read_text() + "\n# my own note below\n")
        assert fails() == []

        # The session-start hook reports changed rules and writes nothing.
        clone = td / "clone"
        for part in ("core", "bus"):
            shutil.copytree(REPO / part, clone / part, ignore=shutil.ignore_patterns("runtime", "services.yaml"))
        with open(clone / "core/RULES.md", "a") as f:
            f.write("\nINJECTED\n")
        before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
        out = tool("agy_session_start.py", base=clone)
        assert "differs" in json.loads(out.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"], out.stdout
        assert before == {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}

        # Unpaired markers stop the sync instead of eating settings.
        for path, txt in ((cx, '# BEGIN multi-agent-ops/core managed block\nmodel = "x"\n[mcp]\nuser = "keep"\n'),
                          (gem, "<!-- BEGIN multi-agent-ops/rules managed block -->\nkeep me\n")):
            path.write_text(txt)
            assert tool("sync_agents.py").returncode == 2 and path.read_text() == txt, path
    print("[PASS] security: sync keeps only safe rules, audit catches tampering, session hook is read-only")


def test_qwait():
    with tempfile.TemporaryDirectory(prefix="mao_sec_") as td:
        td = Path(td)

        def fake(name, body):
            (td / name).write_text("#!/bin/sh\n" + body + "\n")
            os.chmod(td / name, 0o700)

        def qwait(*args):
            return run([REPO / "hpc-sge/bin/qwait.sh", *args], env_extra={"PATH": f"{td}:{os.environ['PATH']}"})

        fake("sleep", f'echo "$1" >> {td}/slept')
        fake("qacct", "exit 1")
        fake("qstat", "exit 1")
        r = qwait("123", "1")
        assert r.returncode == 5 and "UNKNOWN" in r.stdout and "left the queue" not in r.stdout, r.stdout
        assert set((td / "slept").read_text().split()) == {"10"}
        for args in (("123", "abc"), ("123", "60", "x"), ("123", "-5"), ("12a",)):
            assert qwait(*args).returncode == 64, args
        fake("qstat", "exit 0")
        assert qwait("123").returncode == 0
        fake("qstat", "echo '123 0.5 job me Eqw'")
        assert qwait("123", "060").returncode == 2
    print("[PASS] security: qwait.sh reports unknown state and rejects bad intervals")


def test_qcheck_security():
    qcheck = [PY, str(REPO / "hpc-sge/bin/qcheck.py")]
    # Reject option-like / malformed CLI inputs before invoking any SGE binary.
    for bad in (
        ["--job=-f"], ["123;id"], ["9" * 20], ["--user=-x"], ["--user", "a b"],
        ["--plan", "--pe=-omp"], ["--plan", "--gpu-type=L40S;id"], ["--plan", "--queue=-all"],
        ["--mine", "--limit", "0"], ["--mine", "--limit", "101"],
    ):
        r = run(qcheck + bad)
        assert r.returncode == 64, (bad, r.returncode, r.stderr)

    with tempfile.TemporaryDirectory(prefix="mao_sec_qc_") as td:
        td = Path(td)
        log_qconf = td / "qconf.log"
        log_qalter = td / "qalter.log"

        def fake(name, body):
            p = td / name
            p.write_text("#!/bin/sh\n" + body + "\n")
            os.chmod(p, 0o700)

        fake("qstat", r"""
case "$*" in
  "-g c -U "*|"-g c")
    printf 'CLUSTER QUEUE CQLOAD USED RES AVAIL TOTAL aoACDS cdsuE\n'
    printf '----------------------------------------------------\n'
    printf 'cpu_q 0.10 4 0 28 32 0 0\n'
    printf -- '-evil 0.00 0 0 16 16 0 0\n'
    ;;
  "-u *")
    printf 'job-ID prior name user state submit/start at queue slots\n'
    printf '201 0.0 bob_job bob qw 12/20/2026 06:00:00 2\n'
    printf '202 0.0 hold_me alice hqw 12/20/2026 06:01:00 2\n'
    printf '203 0.0 bad_esc alice Eqw 12/20/2026 06:02:00 2\n'
    printf '204 0.0 my_qw1 alice qw 12/20/2026 06:03:00 2\n'
    printf '205 0.0 my_qw2 alice qw 12/20/2026 06:04:00 2\n'
    printf '206 0.0 my_qw3 alice qw 12/20/2026 06:05:00 2\n'
    ;;
  "-j 201")
    printf 'owner: bob\njob_name: bob_job\n'
    ;;
  "-j 202")
    printf 'owner: alice\njob_name: hold_me\njid_predecessor_list: 201\n'
    ;;
  "-j 203")
    printf 'owner: alice\njob_name: \033[31mevil\342\200\256name\nerror reason 1: \033[31mboom\342\200\256path\007\n'
    ;;
  "-j 204"|"-j 205"|"-j 206")
    printf 'owner: alice\njob_name: my_qw\nparallel environment: omp range: 2\n'
    ;;
esac
""")
        fake("qconf", f'echo "$*" >> {log_qconf}\nprintf "qname cpu_q\\nqtype BATCH\\npe_list omp\\nslots 32\\nh_rt 12:00:00\\n"')
        fake("qhost", r"""
printf 'HOSTNAME ARCH NCPU LOAD MEMTOT MEMUSE SWAPTO SWAPUS\n'
printf 'n1 linux-x64 32 0.10 128.0G 2.0G 8.0G 0.0\n'
printf '   cpu_q BIP 0/4/32\n'
""")
        fake("qalter", f'echo "$*" >> {log_qalter}\necho "verification: found suitable queue(s)"')
        env_m = {"PATH": f"{td}:{os.environ['PATH']}"}

        # 1. Option-like queue name `-evil` is never passed to qconf -sq.
        r0 = run(qcheck + ["--user", "alice"], env_extra=env_m)
        assert r0.returncode == 0, (r0.returncode, r0.stderr)
        assert "-evil" not in log_qconf.read_text(), log_qconf.read_text()

        # 2. ANSI escapes, control chars, and Unicode bidi overrides are stripped from Eqw output.
        r203 = run(qcheck + ["--user", "alice", "203"], env_extra=env_m)
        assert r203.returncode == 2
        assert "\x1b" not in r203.stdout and "\u202e" not in r203.stdout and "\x07" not in r203.stdout, repr(r203.stdout)
        assert "boompath" in r203.stdout

        # 3. qalter is never called on another user's job (201) or a held job (202).
        assert run(qcheck + ["--user", "alice", "201"], env_extra=env_m).returncode == 0
        assert run(qcheck + ["--user", "alice", "202"], env_extra=env_m).returncode == 0
        assert not log_qalter.exists(), log_qalter.read_text()

        # 4. --mine --limit 2 bounds per-job qalter calls and only uses `-w v <digits>`.
        rm = run(qcheck + ["--user", "alice", "--mine", "--limit", "2"], env_extra=env_m)
        assert "more pending jobs omitted" in rm.stdout, rm.stdout
        if log_qalter.exists():
            for ln in log_qalter.read_text().splitlines():
                assert re.fullmatch(r"-w v [0-9]+", ln.strip()), ln
    print("[PASS] security: qcheck.py strips escapes/bidi, blocks option injection, bounds --mine, guards qalter")


TESTS = [test_pretool_guard, test_git_guard, test_worktree_merge, test_bus, test_mcp_bridge, test_mcp_audit, test_core,
         test_qwait, test_qcheck_security]


def main():
    for t in TESTS:
        t()


if __name__ == "__main__":
    main()
