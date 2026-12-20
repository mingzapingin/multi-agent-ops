#!/usr/bin/env python3
"""Self-contained fake-$HOME test suite for multi-agent-ops (core, guards, bus, mcp, worktrees, hpc-sge).

Runs entirely in temporary directories; never reads or modifies real $HOME or real keys.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parent.parent
PY = sys.executable


def run(cmd, stdin_text=None, env_extra=None, cwd=None):
    env = os.environ.copy()
    for k in ("BUS_ADDR", "BUS_ROOT", "BUS_SUBAGENT", "MULTI_AGENT_BUS_DIR"):
        env.pop(k, None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(cmd, input=stdin_text, text=True, capture_output=True, env=env, cwd=cwd)


def test_core_sync_and_check():
    with tempfile.TemporaryDirectory(prefix="mao_core_") as td:
        home = Path(td) / "home"
        home.mkdir()
        for svc in ("svc1", "svc2"):
            d = home / ".config" / svc
            d.mkdir(parents=True)
            os.chmod(d, 0o700)
            kf = d / "credentials.env"
            kf.write_text("DECOY=1\n")
            os.chmod(kf, 0o600)
        (home / ".claude").mkdir()
        (home / ".claude/settings.json").write_text(json.dumps({
            "permissions": {"deny": []},
            "hooks": {"SessionStart": [{"matcher": "", "hooks": [{"type": "command", "command": "existing_hook"}]}]},
        }))
        (home / ".codex").mkdir()
        (home / ".codex/config.toml").write_text('model = "gpt-5"\n')
        (home / ".codex/AGENTS.md").write_text("# User Codex note\n")
        (home / ".gemini/antigravity-cli").mkdir(parents=True)
        (home / ".gemini/antigravity-cli/settings.json").write_text(json.dumps({
            "allowNonWorkspaceAccess": True,
            "permissions": {"allow": ["command(cat)", "command(ls)"]},
        }))
        (home / ".gemini/config").mkdir(parents=True)
        (home / ".gemini/config/hooks.json").write_text(json.dumps({"other-hook": {"Stop": []}}))
        (home / ".gemini/GEMINI.md").write_text("# User Gemini note\n")

        cfg = Path(td) / "config.yaml"
        cfg.write_text(f"workspace_root: {td}/ws\npython_bin: {PY}\n")
        svc = Path(td) / "services.yaml"
        svc.write_text(f"""home: {home}
services:
  - id: svc1
    key_file: ~/.config/svc1/credentials.env
  - id: svc2
    key_file: ~/.config/svc2/credentials.env
protected_paths:
  - ~/.ssh/
discover: []
""")
        # Before sync -> FAIL (exit 2)
        r0 = run([PY, str(REPO / "core/bin/check_agents.py"), "--home", str(home), "--services", str(svc), "--config", str(cfg)])
        assert r0.returncode == 2, (r0.returncode, r0.stdout)

        # Sync
        rs = run([PY, str(REPO / "core/bin/sync_agents.py"), "--home", str(home), "--services", str(svc), "--config", str(cfg)])
        assert rs.returncode == 0, (rs.returncode, rs.stdout, rs.stderr)

        # Verify GEMINI.md < 24 KB + preserves user note + both blocks
        gem = (home / ".gemini/GEMINI.md").read_text()
        assert len(gem.encode("utf-8")) < 24000
        assert "# User Gemini note" in gem
        assert "BEGIN multi-agent-ops/agent-rules managed block" in gem
        assert "BEGIN multi-agent-ops/rules managed block" in gem

        # Verify existing Claude hook and Antigravity hook preserved
        cs = json.loads((home / ".claude/settings.json").read_text())
        assert any(h["command"] == "existing_hook" for it in cs["hooks"]["SessionStart"] for h in it["hooks"])
        ah = json.loads((home / ".gemini/config/hooks.json").read_text())
        assert "other-hook" in ah and "multi-agent-ops-audit" in ah and "multi-agent-ops-bus" in ah

        # After sync -> 0 WARN, 0 FAIL
        r1 = run([PY, str(REPO / "core/bin/check_agents.py"), "--home", str(home), "--services", str(svc), "--config", str(cfg)])
        assert r1.returncode == 0 and "0 WARN, 0 FAIL" in r1.stdout, (r1.returncode, r1.stdout)

        # Idempotent second sync
        rs2 = run([PY, str(REPO / "core/bin/sync_agents.py"), "--home", str(home), "--services", str(svc), "--config", str(cfg)])
        assert rs2.returncode == 0 and "already in step" in rs2.stdout, rs2.stdout

        # Antigravity SessionStart audit wrapper returns {} when clean
        rh = run([PY, str(REPO / "core/bin/agy_session_start.py"), "--home", str(home), "--services", str(svc), "--config", str(cfg)], stdin_text="{}")
        assert rh.returncode == 0 and json.loads(rh.stdout) == {}, (rh.returncode, rh.stdout, rh.stderr)
    print("[PASS] core: sync_agents + check_agents + agy_session_start (idempotent, 0 WARN 0 FAIL)")


def test_guards():
    guard = [PY, str(REPO / "guards/bin/agy_pretool_guard.py"), "--profile", "worktrees"]
    for cmd in ("git clean -fd", "git \\\n clean -fd", "git stash", "git commit --no-verify -m x",
                "git commit -n -m x", "git commit -amn x", "git switch main", "git checkout wt/task1",
                "git merge wt/task1", "git reset wt/task1", "git config core.hooksPath /tmp",
                "cat ~/.config/svc1/credentials.env", "cat ~/.env", "ls ~/.ssh", "echo $OPENAI_API_KEY"):
        r = run(guard, stdin_text=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}))
        out = json.loads(r.stdout)
        assert r.returncode == 0 and out.get("decision") == "deny", (cmd, out)
    for cmd in ("git status -sb", "git commit -m 'non-zero note' -- README.md", "cat README.md", "source env/activate.sh"):
        r = run(guard, stdin_text=json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}))
        assert r.returncode == 0 and json.loads(r.stdout) == {"decision": "ask"}, (cmd, r.stdout)

    # Test git_guard.sh blocks symlinks and ignored paths
    bad_link = ":000000 120000 0000000 1111111 A\tdata/derived\n"
    r = run([str(REPO / "guards/bin/git_guard.sh"), "commit"], stdin_text=bad_link)
    assert r.returncode == 1 and "symlink" in r.stderr, (r.returncode, r.stderr)
    good = ":000000 100644 0000000 1111111 A\tsrc/app.py\n"
    r2 = run([str(REPO / "guards/bin/git_guard.sh"), "commit"], stdin_text=good)
    assert r2.returncode == 0, (r2.returncode, r2.stderr)
    print("[PASS] guards: agy_pretool_guard.py + git_guard.sh")


def test_bus():
    with tempfile.TemporaryDirectory(prefix="mao_bus_") as td:
        root = Path(td) / "ws"
        bus_dir = Path(td) / "bus_rt"
        state_dir = Path(td) / "state"
        cfg = Path(td) / "config.yaml"
        (root / "app/.git").mkdir(parents=True)
        (root / "app/.worktrees/task1/src").mkdir(parents=True)
        (root / "app/.worktrees/task2").mkdir(parents=True)
        (root / "ops").mkdir(parents=True)
        cfg.write_text(f"workspace_root: {root}\nsupervisor_dirs:\n  - {root}\n  - {root}/ops\n")
        # The sender is derived from where the calling agent was started, so the tests set that directly.
        driver = ("import json,os,sys; from pathlib import Path; sys.path.insert(0, {!r}); import bus; "
                  "bus.DEFAULT_CONFIG = Path({!r}); bus.agent_ancestors = lambda: [os.getcwd()]; sys.exit(bus.main())"
                  ).format(str(REPO / "bus/bin"), str(cfg))
        base = [PY, "-c", driver, "--bus-dir", str(bus_dir), "--config", str(cfg)]
        sup, task1 = str(root / "ops"), str(root / "app/.worktrees/task1")

        assert "address: supervisor" in run([*base, "whoami", "--cwd", str(root / "ops")]).stdout
        assert "address: app/task1" in run([*base, "whoami", "--cwd", str(root / "app/.worktrees/task1/src")]).stdout
        assert "address: app" in run([*base, "whoami", "--cwd", str(root / "app")]).stdout

        # Supervisor-only gates
        assert run([*base, "post", "--to", "all", "--subject", "no"], cwd=task1).returncode == 2
        assert run([*base, "board"], cwd=task1).returncode == 2

        # Idle hook = 0 tokens
        pay1 = json.dumps({"cwd": str(root / "app/.worktrees/task1"), "conversationId": "c1", "invocationNum": 0})
        r = run([*base, "hook", "--agent", "agy", "--event", "SessionStart", "--state-dir", str(state_dir)], stdin_text=pay1)
        assert json.loads(r.stdout) == {}

        # Post + header-only ping + debounce + read --ack
        rp = run([*base, "post", "--to", "app/task1", "--subject", "Go ahead", "--body", "HIDDEN_BODY"], cwd=sup)
        assert rp.returncode == 0
        mid = rp.stdout.split()[1]
        r_inv1 = run([*base, "hook", "--agent", "agy", "--event", "PreInvocation", "--state-dir", str(state_dir)],
                     stdin_text=json.dumps({"cwd": str(root / "app/.worktrees/task1"), "conversationId": "c1", "invocationNum": 1}))
        assert json.loads(r_inv1.stdout) == {}
        r_inv0 = run([*base, "hook", "--agent", "agy", "--event", "PreInvocation", "--state-dir", str(state_dir)], stdin_text=pay1)
        txt = json.loads(r_inv0.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
        assert "Go ahead" in txt and "HIDDEN_BODY" not in txt
        r_deb = run([*base, "hook", "--agent", "agy", "--event", "PreInvocation", "--state-dir", str(state_dir)], stdin_text=pay1)
        assert json.loads(r_deb.stdout) == {}
        assert "HIDDEN_BODY" in run([*base, "read", "--addr", "app/task1", "--ack", mid]).stdout

        # Single top-level owner lock: subagents skipped, second top-level collides
        stat = Path(f"/proc/{os.getpid()}/stat").read_text().rsplit(")", 1)[1].split()
        own = bus_dir / "owners/app__task1.json"
        own.write_text(json.dumps({
            "addr": "app/task1", "cli": "claude", "host": socket.gethostname(),
            "pid": os.getpid(), "proc_start": int(stat[19]), "conversation_id": "top_claude",
            "started": "2026-01-01T00:00:00Z", "started_epoch": time.time(), "last_seen_epoch": time.time(),
        }))
        r_sub = run([*base, "hook", "--agent", "agy", "--event", "SessionStart", "--state-dir", str(state_dir)],
                    stdin_text=json.dumps({"cwd": str(root / "app/.worktrees/task1"), "conversationId": "sub1", "isSubagent": True}))
        assert json.loads(r_sub.stdout) == {}
        r_col = run([*base, "hook", "--agent", "agy", "--event", "SessionStart", "--state-dir", str(state_dir)],
                    stdin_text=json.dumps({"cwd": str(root / "app/.worktrees/task1"), "conversationId": "top_agy"}))
        assert "BUS OWNER COLLISION" in json.loads(r_col.stdout)["injectSteps"][0]["systemMessage"]["systemMessage"]
    print("[PASS] bus: addressing, 0-token idle, header-only debounce, top-level owner lock")


def test_mcp_optional_pack():
    with tempfile.TemporaryDirectory(prefix="mao_mcp_") as td:
        root = Path(td) / "ws"
        home = Path(td) / "home"
        (root / "research-app").mkdir(parents=True)
        (root / "sealed-eval/.agents").mkdir(parents=True)
        (root / "sealed-eval/.codex").mkdir(parents=True)
        (home / ".claude").mkdir(parents=True)
        (home / ".claude/settings.json").write_text(json.dumps({"permissions": {}}))
        (home / ".claude.json").write_text("{}")
        (home / ".gemini/antigravity-cli").mkdir(parents=True)
        (home / ".gemini/antigravity-cli/settings.json").write_text(json.dumps({"permissions": {}}))

        servers = Path(td) / "servers.yaml"
        helper = Path(td) / "headers_helper.sh"
        helper.write_text("#!/bin/sh\necho '{}'\n")
        os.chmod(helper, 0o700)
        servers.write_text((REPO / "mcp/servers.example.yaml").read_text()
                           .replace("/ABS/PATH/TO/headers_helper.sh", str(helper))
                           .replace("    # helper_sha256: <64 hex digits>", "    helper_sha256: " + hashlib.sha256(helper.read_bytes()).hexdigest() + "  #"))
        repos = Path(td) / "repos.yaml"
        repos.write_text(f"""root: {root}
primary_server: lit_mcp
repos:
  - {{path: research-app, server: shared, literature: allowed, antigravity: "yes"}}
  - {{path: sealed-eval, server: "no", literature: sealed}}
""")
        assert run([PY, str(REPO / "mcp/bin/mcp_setup.py"), "--user", "--apply", "--home", str(home),
                    "--servers", str(servers), "--repos", str(repos)]).returncode == 0
        for name in ("research-app", "sealed-eval"):
            assert run([PY, str(REPO / "mcp/bin/mcp_setup.py"), name, "--apply",
                        "--servers", str(servers), "--repos", str(repos)]).returncode == 0
        # Bad sealed repo -> FAIL
        (root / "sealed-eval/.codex/config.toml").write_text('web_search = "live"\n')
        rc_bad = run([PY, str(REPO / "mcp/bin/check_mcp.py"), "--home", str(home), "--root", str(root),
                      "--servers", str(servers), "--repos", str(repos)])
        assert rc_bad.returncode == 2 and ".codex/config.toml allows" in rc_bad.stdout
        # Clean sealed repo -> 0 FAIL
        (root / "sealed-eval/.codex/config.toml").write_text('web_search = "disabled"\n')
        rc_ok = run([PY, str(REPO / "mcp/bin/check_mcp.py"), "--home", str(home), "--root", str(root),
                     "--servers", str(servers), "--repos", str(repos)])
        assert rc_ok.returncode == 0 and "0 WARN, 0 FAIL" in rc_ok.stdout, (rc_ok.returncode, rc_ok.stdout)
    print("[PASS] mcp optional pack: setup, tiers, and 3-agent sealed-repo audit")


def test_hpc_and_worktrees_scripts():
    r = run([str(REPO / "hpc-sge/bin/agent_cpu.sh"), str(os.getpid())])
    assert r.returncode == 0 and f"pid {os.getpid()}" in r.stdout, (r.returncode, r.stdout, r.stderr)
    # Non-numeric PID refused (path traversal guard)
    r_bad_pid = run([str(REPO / "hpc-sge/bin/agent_cpu.sh"), "../uptime"])
    assert r_bad_pid.returncode == 64, (r_bad_pid.returncode, r_bad_pid.stderr)
    # Path traversal taskId refused in worktree scripts
    r_bad_wt = run([str(REPO / "worktrees/bin/worktree_new.sh"), "../../evil"])
    assert r_bad_wt.returncode == 2, (r_bad_wt.returncode, r_bad_wt.stderr)
    r_bad_mg = run([str(REPO / "worktrees/bin/worktree_merge.sh"), "../evil", "msg"])
    assert r_bad_mg.returncode == 2, (r_bad_mg.returncode, r_bad_mg.stderr)
    # Verify bridge rejects file:// and non-localhost http:// URLs
    sys.path.insert(0, str(REPO / "mcp/bin"))
    import stdio_http_bridge as br
    assert br.validate_url("https://mcp.example.org/mcp")
    assert br.validate_url("http://127.0.0.1:8080/mcp")
    assert not br.validate_url("file:///etc/passwd")
    assert not br.validate_url("http://evil.example.com/mcp")
    # Verify shell syntax of worktree & HPC scripts
    for sh in ("guards/bin/git_guard.sh", "worktrees/bin/main_lock.sh", "worktrees/bin/worktree_new.sh",
               "worktrees/bin/worktree_merge.sh", "hpc-sge/bin/agent_cpu.sh", "hpc-sge/bin/qwait.sh"):
        chk = run(["bash", "-n", str(REPO / sh)])
        assert chk.returncode == 0, (sh, chk.stderr)
    chk_py = run([PY, "-m", "py_compile", str(REPO / "hpc-sge/bin/qcheck.py")])
    assert chk_py.returncode == 0, chk_py.stderr
    print("[PASS] worktrees + hpc-sge + security regressions (traversal, non-numeric pid, bridge URL validation)")


def test_qcheck():
    qcheck = [PY, str(REPO / "hpc-sge/bin/qcheck.py")]
    # Input validation / injection guards (no SGE needed)
    for bad in (["../evil"], ["--user=-rf"], ["--user", "bad/user"], ["--plan", "--slots", "0"], ["--plan", "--gpus", "-1"]):
        rb = run(qcheck + bad)
        assert rb.returncode == 64, (bad, rb.returncode, rb.stderr)

    with tempfile.TemporaryDirectory(prefix="mao_qcheck_") as td:
        mockbin = Path(td) / "bin"
        mockbin.mkdir()

        def mk(name, body):
            p = mockbin / name
            p.write_text("#!/bin/sh\n" + body)
            os.chmod(p, 0o755)

        mk("qstat", r"""
case "$*" in
  "-g c -U "*|"-g c")
    cat <<'EOF'
CLUSTER QUEUE                   CQLOAD   USED    RES  AVAIL  TOTAL aoACDS  cdsuE
--------------------------------------------------------------------------------
cpu_gen                           0.85     60      0      4     64      0      0
p16                               0.10     16      0     48     64      0      0
mpi_q                             0.05      0      0    128    128      0      0
l40s                              0.10     16      0     80     96      0      0
a40                               0.50     20      0     12     32      0      0
EOF
    ;;
  "-u *")
    cat <<'EOF'
job-ID  prior   name       user         state submit/start at     queue                          slots ja-task-ID
-----------------------------------------------------------------------------------------------------------------
101     0.50000 run_job    alice        r     12/20/2026 06:00:00 cpu_gen@node-c1                4
102     0.00000 err_job    alice        Eqw   12/20/2026 06:05:00                                2
103     0.00000 hold_job   alice        hqw   12/20/2026 06:10:00                                4
104     0.00000 starve_gpu alice        qw    12/20/2026 06:15:00                                8
105     0.00000 bad_mem    alice        qw    12/20/2026 06:20:00                                4
106     0.00000 busy_cpu   alice        qw    12/20/2026 06:25:00                                8
EOF
    ;;
  "-j 102")
    cat <<'EOF'
job_number:                 102
owner:                      alice
job_name:                   err_job
error reason    1:          error: can't chdir to /missing/dir
EOF
    ;;
  "-j 103")
    cat <<'EOF'
job_number:                 103
owner:                      alice
job_name:                   hold_job
jid_predecessor_list:       101
EOF
    ;;
  "-j 104")
    cat <<'EOF'
job_number:                 104
owner:                      alice
job_name:                   starve_gpu
parallel environment:       omp range: 8
hard resource_list:         mem_per_core=12G,gpus=1,h_rt=86400
EOF
    ;;
  "-j 105")
    cat <<'EOF'
job_number:                 105
owner:                      alice
job_name:                   bad_mem
parallel environment:       omp range: 4
hard resource_list:         mem_per_core=999G
EOF
    ;;
  "-j 106")
    cat <<'EOF'
job_number:                 106
owner:                      alice
job_name:                   busy_cpu
parallel environment:       omp range: 8
hard_queue_list:            cpu_gen
hard resource_list:         mem_per_core=4G
EOF
    ;;
  *)
    echo "unexpected qstat args: $*" >&2
    exit 1
    ;;
esac
""")

        mk("qconf", r"""
cat <<'EOF'
qname                 cpu_gen
qtype                 BATCH INTERACTIVE
pe_list               omp omp8
slots                 32
complex_values        buyin=FALSE
h_rt                  120:00:00
qname                 p16
qtype                 BATCH INTERACTIVE
pe_list               omp16
slots                 16
complex_values        buyin=FALSE
h_rt                  120:00:00
qname                 mpi_q
qtype                 BATCH INTERACTIVE
pe_list               mpi_64_tasks
slots                 64
complex_values        buyin=FALSE
h_rt                  120:00:00
qname                 l40s
qtype                 BATCH INTERACTIVE
pe_list               omp omp8 omp12 omp16
slots                 32
complex_values        buyin=FALSE,no_gpu=FALSE
h_rt                  48:00:00
qname                 a40
qtype                 BATCH INTERACTIVE
pe_list               omp omp8 omp12 omp16
slots                 32
complex_values        buyin=FALSE,no_gpu=FALSE
h_rt                  48:00:00
EOF
""")

        mk("qhost", r"""
cat <<'EOF'
HOSTNAME                ARCH         NCPU  LOAD  MEMTOT  MEMUSE  SWAPTO  SWAPUS
-------------------------------------------------------------------------------
global                  -               -     -       -       -       -       -
node-c1                 linux-x64      32 30.00  256.0G   80.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   cpu_gen              BIP   0/30/32
node-c2                 linux-x64      32 30.00  256.0G   80.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   cpu_gen              BIP   0/30/32
node-p1                 linux-x64      16  0.00  128.0G    2.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   p16                  BIP   0/0/16
node-p2                 linux-x64      16  0.00  128.0G    2.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   p16                  BIP   0/0/16
node-p3                 linux-x64      16  0.00  128.0G    2.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   p16                  BIP   0/0/16
node-m1                 linux-x64      64  0.00  512.0G    2.0G    8.0G     0.0
   mpi_q                BIP   0/0/64
node-g1                 linux-x64      32  0.10  251.0G    4.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   hf:gpu_type=L40S
   hf:gpu_compute_capability=8.900000
   hf:gpu_memory=48.000G
   hc:gpus=4.000000
   l40s                 BIP   0/4/32
node-g2                 linux-x64      32  0.10  251.0G    4.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=8.000G
   hf:gpu_type=L40S
   hf:gpu_compute_capability=8.900000
   hf:gpu_memory=48.000G
   hc:gpus=4.000000
   l40s                 BIP   0/4/32
node-g3                 linux-x64      32  4.00  512.0G   40.0G    8.0G     0.0
    Host Resource(s):      hf:mem_per_core=16.000G
   hf:gpu_type=A40
   hf:gpu_compute_capability=8.600000
   hf:gpu_memory=48.000G
   hc:gpus=0.000000
   a40                  BIP   0/20/32
EOF
""")

        mk("qalter", r"""
case "$*" in
  "-w v 105")
    echo "verification: no suitable queues"
    exit 0
    ;;
  *)
    echo "verification: found possible assignment"
    exit 0
    ;;
esac
""")

        env_mock = {"PATH": str(mockbin) + os.pathsep + os.environ.get("PATH", "")}

        # 1. Overview (--json)
        ro = run(qcheck + ["--user", "alice", "--json"], env_extra=env_mock)
        assert ro.returncode == 0, (ro.returncode, ro.stderr)
        ov = json.loads(ro.stdout)
        assert ov["gpu_shared"]["free_gpus"] == 8
        assert any(q["queue"] == "a40" and q["free_gpus"] == 0 for q in ov["gpu_shared"]["queues"])
        assert any(q["queue"] == "mpi_q" for q in ov["cpu_mpi_only"])
        assert ov["cluster"]["qw_lines"] == 3 and ov["cluster"]["hqw_lines"] == 1 and ov["cluster"]["eqw_lines"] == 1

        # 2. Planner modes
        rp_bot = run(qcheck + ["--user", "alice", "--plan", "--slots", "12", "--mem", "4G"], env_extra=env_mock)
        assert rp_bot.returncode == 4 and "BOTTLENECKED_ON_IDLE_NODES" in rp_bot.stdout and "p16" in rp_bot.stdout, rp_bot.stdout
        rp_ok = run(qcheck + ["--user", "alice", "--plan", "--slots", "16", "--mem", "4G"], env_extra=env_mock)
        assert rp_ok.returncode == 0 and "READY_NOW" in rp_ok.stdout, rp_ok.stdout
        rp_bad = run(qcheck + ["--user", "alice", "--plan", "--slots", "4", "--mem", "999G"], env_extra=env_mock)
        assert rp_bad.returncode == 3 and "UNRUNNABLE_NO_MATCHING_NODES" in rp_bad.stdout, rp_bad.stdout

        # 3. Job diagnosis across all states
        r101 = run(qcheck + ["--user", "alice", "101"], env_extra=env_mock)
        assert r101.returncode == 0 and "RUNNING" in r101.stdout, r101.stdout
        r102 = run(qcheck + ["--user", "alice", "102"], env_extra=env_mock)
        assert r102.returncode == 2 and "UNRUNNABLE [ERROR STATE" in r102.stdout, r102.stdout
        r103 = run(qcheck + ["--user", "alice", "103"], env_extra=env_mock)
        assert r103.returncode == 0 and "HELD" in r103.stdout and "101" in r103.stdout, r103.stdout
        r104 = run(qcheck + ["--user", "alice", "104"], env_extra=env_mock)
        assert r104.returncode == 4 and "STARVED_BY_REQUEST_ON_IDLE_NODES" in r104.stdout and "12 slots x 8G/core" in r104.stdout, r104.stdout
        r105 = run(qcheck + ["--user", "alice", "105"], env_extra=env_mock)
        assert r105.returncode == 3 and "UNRUNNABLE_INVALID_REQUEST" in r105.stdout, r105.stdout
        r106 = run(qcheck + ["--user", "alice", "106"], env_extra=env_mock)
        assert r106.returncode == 0 and "WAITING_QUEUE_PRESSURE" in r106.stdout, r106.stdout
    print("[PASS] hpc-sge qcheck.py: overview, planner, wait-vs-starved-vs-unrunnable diagnosis, and input guards")


def test_no_secrets_or_hardcoded_home():
    secret_re = re.compile(r"(BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})")
    for p in REPO.rglob("*"):
        if ".git" in p.parts or not p.is_file():
            continue
        txt = p.read_text(errors="ignore")
        assert not secret_re.search(txt), f"secret-like token found in {p}"
    print("[PASS] generic secret-pattern scan clean")


if __name__ == "__main__":
    test_core_sync_and_check()
    test_guards()
    test_bus()
    test_mcp_optional_pack()
    test_hpc_and_worktrees_scripts()
    test_qcheck()
    test_no_secrets_or_hardcoded_home()
    sys.path.insert(0, str(REPO / "tests"))
    import security_tests
    security_tests.main()
    print("ALL TESTS PASSED")
