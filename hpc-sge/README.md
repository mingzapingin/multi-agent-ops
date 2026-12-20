# Optional Pack: HPC / Sun Grid Engine Helpers (`hpc-sge/`)

Skip this pack completely if you work on a laptop or non-SGE cluster.

| Path | Purpose |
|---|---|
| `RULES.hpc.md` | Login-node CPU reaper budget, `qsub` sizing & validation, 5–20 min job check, `$HOME` quota hygiene |
| `bin/agent_cpu.sh` | Checks how close the running `claude`, `agy`/`antigravity`, or `codex` process tree is to the login-node CPU reaper limit |
| `bin/qcheck.py` | Read-only SGE queue crowdedness overview, pre-submit `--plan` dry-run, and job-wait vs. starved-on-idle-nodes diagnoser (stdlib-only, Python 3.6+) |
| `bin/qwait.sh` | Smart background SGE job waiter (detects `Eqw`, skips held `hqw`, runs `qalter -w v` at 5 min, calls `qcheck.py` on `qw` at 20 min) |
| `templates/job.qsub` | Clean starting template for SGE batch scripts |

### Tip for Antigravity (`agy_safe_commands`)
If you enable `packs.hpc_sge: true` and want Antigravity to auto-allow read-only queue checks without failing `check_agents.py`, add `qstat`, `qacct`, and the absolute path to `hpc-sge/bin/qcheck.py` under `agy_safe_commands` in your local `config.yaml`.
