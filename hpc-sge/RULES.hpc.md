# HPC / Grid Engine Operating Rules (`hpc-sge/RULES.hpc.md`)

Optional add-on to `core/RULES.md` for shared HPC clusters with login-node CPU reapers and SGE (`qsub`).

## Login-node CPU budget
- **HPC-B1** Login-node reapers kill interactive processes that exceed their CPU budget (commonly > 15 CPU-min AND > 25% of lifetime), and the agent's total **includes every command it ran**. Keep login-node work light (< ~30 s CPU each); send heavy tests, scans, and model fits through `qsub` (or run interactive heavy work inside `qrsh`).
- **HPC-B2** Run `hpc-sge/bin/agent_cpu.sh` at the start of long steps and about hourly. Exit 1 (warn): light commands only. Exit 2 (limit reached): commit, update `STATE.md`, and restart the session.

## Submitting & waiting on SGE jobs
- **HPC-C1** Every path a batch job touches (script, `-wd`, `-o`/`-e`, inputs, outputs) must live on shared cluster storage (never node-local `/tmp` or `/scratch` outside the job's own `$TMPDIR`). Do not move or delete paths while a job is queued.
- **HPC-C2** Validate new resource requests with `qsub -w v <options> <script>` before relying on them.
- **HPC-C3** Size cores, memory, and `h_rt` from a measured run (×1.5–2 headroom) and document the basis in the submit script; print stage progress lines.
- **HPC-D1** Check every submitted job **5–20 min after `qsub`** and classify it: `r` (running), `E`/`Eqw` (fix & resubmit), `qw` (`qalter -w v` to distinguish unrunnable request vs. queue pressure).
- **HPC-D2** Never wait with a blind `qstat` loop. Use `hpc-sge/bin/qwait.sh <job_id>` in the background (exits 0 done, 2 error, 3 unrunnable, 4 still `qw` at threshold), then read the job log.
- **HPC-D3** Before submitting or when a valid job stays `qw` past 20 min, run `hpc-sge/bin/qcheck.py` (overview / `--plan`) or `hpc-sge/bin/qcheck.py <job_id>` (separates genuine queue pressure from requests starving on idle nodes, e.g. high `mem_per_core`, overly strict `h_rt`, or slot-width mismatches).

## Storage & `$HOME` quota
- **HPC-E1** Keep caches (`PIP_CACHE_DIR`, `CONDA_PKGS_DIRS`, `MPLCONFIGDIR`, `XDG_CACHE_HOME`, `NUMBA_CACHE_DIR`) inside project storage rather than small `$HOME` quotas.
