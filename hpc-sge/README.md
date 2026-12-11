# Optional Pack: HPC / Sun Grid Engine Helpers (`hpc-sge/`)

Skip this pack completely if you work on a laptop or non-SGE cluster.

| Path | Purpose |
|---|---|
| `RULES.hpc.md` | Login-node CPU reaper budget, `qsub` sizing & validation, 5–20 min job check, `$HOME` quota hygiene |
| `bin/agent_cpu.sh` | Checks how close the running `claude`, `agy`/`antigravity`, or `codex` process tree is to the login-node CPU reaper limit |
| `bin/qwait.sh` | Smart background SGE job waiter (detects `Eqw`, skips held `hqw`, runs `qalter -w v` at 5 min, diagnoses `qw` at 20 min) |
| `templates/job.qsub` | Clean starting template for SGE batch scripts |
