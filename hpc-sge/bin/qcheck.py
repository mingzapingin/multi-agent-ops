#!/usr/bin/env python3
"""Quick Grid Engine (SGE) queue crowdedness checker, task planner, and job-wait diagnoser.

Read-only helper in multi-agent-ops/hpc-sge/bin/ (never submits, alters, or deletes jobs;
only runs qstat, qhost, qconf -sq, and verification-only qalter -w v). Stdlib-only, Python 3.6+ compatible.

Modes:
  qcheck.py                          Cluster crowdedness & accessible CPU/GPU queues for task planning
  qcheck.py <JOBID>                  Diagnose why a job is not running (waiting vs starved vs unrunnable)
  qcheck.py --mine                   Diagnose all of your pending/error jobs
  qcheck.py --plan [options]         Dry-run a resource request against live accessible nodes

Exit codes (aligned with qwait.sh):
  0   ok / running / held / normal wait (queue pressure or dispatch cycle)
  2   job in ERROR state (Eqw/Ehqw) -- unrunnable as submitted
  3   unrunnable request (no suitable queues or 0 matching accessible nodes)
  4   starved by request while idle nodes exist (relaxing a constraint unlocks free nodes)
  5   SGE query failed (e.g., network/sandbox blocked qstat/qhost)
  64  usage / invalid argument error
"""

import argparse
import getpass
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime

DEFAULT_UTILITY_QUEUES = {"download", "virtualgl", "onrcc-vgl"}
UNUSABLE_FLAGS = set("duEcSs")
ALARM_FLAGS = set("aA")
JOB_ID_RE = re.compile(r"^[0-9]{1,12}$")
USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
IDENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
MAX_MINE_LIMIT = 100


def clean_text(val, max_len=200):
    """Strip ANSI escapes, ASCII control chars, and Unicode format/bidi overrides from untrusted SGE output."""
    if val is None:
        return ""
    s = ANSI_RE.sub("", str(val))
    s = "".join(c for c in s if unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp"))
    s = " ".join(s.split())
    if len(s) > max_len:
        s = s[: max_len - 3] + "..."
    return s


def safe_ident(val):
    return bool(val) and not val.startswith("-") and bool(IDENT_RE.match(val))


def get_utility_queues():
    env = os.environ.get("QCHECK_UTILITY_QUEUES", "").strip()
    if not env:
        return set(DEFAULT_UTILITY_QUEUES)
    return {q.strip() for q in env.split(",") if q.strip()}


def run_cmd(args, timeout=20):
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "command not found: " + args[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ds: %s" % (timeout, " ".join(args))


def parse_mem_gb(val):
    if not val:
        return None
    s = val.strip().upper()
    if s in ("NONE", "INFINITY", "-"):
        return None
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?)(?:I?B)?$", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2)
    scale = {
        "": 1.0 / (1024.0 ** 3),
        "K": 1.0 / (1024.0 ** 2),
        "M": 1.0 / 1024.0,
        "G": 1.0,
        "T": 1024.0,
        "P": 1024.0 ** 2,
    }
    return num * scale[unit]


def parse_hrt_seconds(val):
    if not val:
        return None
    s = val.strip().upper()
    if s in ("NONE", "INFINITY"):
        return None
    if s.isdigit():
        return int(s)
    m = re.match(r"^(\d+):(\d+):(\d+)$", s)
    if m:
        return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)H$", s)
    if m:
        return int(float(m.group(1)) * 3600)
    return None


def fmt_hrt(sec):
    if sec is None:
        return "inf"
    h = sec // 3600
    m = (sec % 3600) // 60
    return ("%dh" % h) if m == 0 else ("%dh%02dm" % (h, m))


def array_task_count(ja):
    if not ja:
        return 1
    total = 0
    for part in ja.split(","):
        m = re.match(r"^(\d+)-(\d+)(?::(\d+))?$", part)
        if m:
            a, b, step = int(m.group(1)), int(m.group(2)), int(m.group(3) or 1)
            if b >= a and step > 0:
                total += (b - a) // step + 1
        elif part.isdigit():
            total += 1
    return max(total, 1)


class QueueSummary(object):
    def __init__(self, name, cqload, used, res, avail, total, aoacds, cdsue):
        self.name = name
        self.cqload = cqload
        self.used = used
        self.res = res
        self.avail = avail
        self.total = total
        self.aoacds = aoacds
        self.cdsue = cdsue
        self.qtype = "BATCH"
        self.pe_list = []
        self.h_rt_sec = None
        self.complex_values = {}
        self.slots_per_node = 0
        self.inferred_gpu_queue = False

    @property
    def is_pub(self):
        return self.name.endswith("-pub")

    @property
    def is_batch(self):
        return "BATCH" in self.qtype.upper()

    @property
    def is_gpu_queue(self):
        return self.complex_values.get("no_gpu", "").upper() == "FALSE" or self.inferred_gpu_queue

    @property
    def is_mpi_only(self):
        if not self.pe_list:
            return False
        return not any(p.startswith("omp") for p in self.pe_list)

    @property
    def is_general_omp(self):
        return (not self.pe_list) or ("omp" in self.pe_list)


class HostQueueInst(object):
    def __init__(self, qname, resv, used, tot, flags):
        self.qname = qname
        self.resv = resv
        self.used = used
        self.tot = tot
        self.flags = flags

    @property
    def usable(self):
        return not any(c in UNUSABLE_FLAGS for c in self.flags)

    @property
    def alarmed(self):
        return any(c in ALARM_FLAGS for c in self.flags)


class HostInfo(object):
    def __init__(self, hostname, ncpu, load, mem_total_gb, mem_used_gb):
        self.hostname = hostname
        self.ncpu = ncpu
        self.load = load
        self.mem_total_gb = mem_total_gb
        self.mem_used_gb = mem_used_gb
        self.mem_per_core_gb = None
        self.free_gpus = None
        self.gpu_type = None
        self.gpu_c = None
        self.gpu_mem_gb = None
        self.queues = {}

    @property
    def has_gpu(self):
        return self.free_gpus is not None or self.gpu_type is not None

    @property
    def total_used_slots(self):
        return sum(qi.used + qi.resv for qi in self.queues.values())

    @property
    def effective_mem_per_core(self):
        if self.mem_per_core_gb is not None:
            return self.mem_per_core_gb
        if self.mem_total_gb is not None and self.ncpu > 0:
            return self.mem_total_gb / float(self.ncpu)
        return None

    def free_slots_in(self, qname):
        qi = self.queues.get(qname)
        if not qi or not qi.usable or qi.alarmed:
            return 0
        q_free = max(0, qi.tot - qi.used - qi.resv)
        host_free = max(0, self.ncpu - self.total_used_slots)
        return min(q_free, host_free)


class JobSpec(object):
    def __init__(
        self,
        job_id=None,
        owner=None,
        project=None,
        name=None,
        state=None,
        submit_time=None,
        wait_minutes=None,
        pe=None,
        slots=1,
        mem_per_core_gb=None,
        h_rt_sec=None,
        gpus=0,
        gpu_type=None,
        gpu_c=None,
        gpu_mem_gb=None,
        hard_queues=None,
        predecessors=None,
        error_reasons=None,
        sched_info=None,
        raw_resources=None,
    ):
        self.job_id = job_id
        self.owner = owner
        self.project = project
        self.name = name
        self.state = state
        self.submit_time = submit_time
        self.wait_minutes = wait_minutes
        self.pe = pe
        self.slots = slots
        self.mem_per_core_gb = mem_per_core_gb
        self.h_rt_sec = h_rt_sec
        self.gpus = gpus
        self.gpu_type = gpu_type
        self.gpu_c = gpu_c
        self.gpu_mem_gb = gpu_mem_gb
        self.hard_queues = list(hard_queues) if hard_queues else []
        self.predecessors = list(predecessors) if predecessors else []
        self.error_reasons = list(error_reasons) if error_reasons else []
        self.sched_info = list(sched_info) if sched_info else []
        self.raw_resources = dict(raw_resources) if raw_resources else {}

    def copy_with(self, **changes):
        kw = dict(self.__dict__)
        kw.update(changes)
        return JobSpec(**kw)


def parse_qstat_g_c(text):
    queues = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 8 and parts[2].isdigit():
            qname = clean_text(parts[0], 64)
            if not safe_ident(qname):
                continue
            try:
                load = float(parts[1])
            except ValueError:
                load = 0.0
            queues[qname] = QueueSummary(
                name=qname,
                cqload=load,
                used=int(parts[2]),
                res=int(parts[3]),
                avail=int(parts[4]),
                total=int(parts[5]),
                aoacds=int(parts[6]),
                cdsue=int(parts[7]),
            )
    return queues


def apply_qconf_sq(queues, text):
    cur = None
    cur_key = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw[0].isspace() and cur and cur_key:
            val_cont = raw.strip().rstrip("\\").strip()
            if cur_key == "pe_list":
                cur.pe_list.extend(v for v in val_cont.split() if v != "NONE")
            continue
        parts = raw.split(None, 1)
        if len(parts) < 2:
            continue
        k, v = parts[0], parts[1].strip().rstrip("\\").strip()
        cur_key = k
        if k == "qname":
            cur = queues.get(v)
        elif cur is not None:
            if k == "qtype":
                cur.qtype = v
            elif k == "pe_list":
                cur.pe_list = [p for p in v.split() if p != "NONE"]
            elif k == "h_rt":
                cur.h_rt_sec = parse_hrt_seconds(v)
            elif k == "slots":
                m = re.match(r"^(\d+)", v)
                if m:
                    cur.slots_per_node = int(m.group(1))
            elif k == "complex_values" and v != "NONE":
                for item in v.split(","):
                    if "=" in item:
                        ck, cv = item.split("=", 1)
                        cur.complex_values[ck.strip()] = cv.strip()


def infer_gpu_queues(queues, hosts):
    """For SGE clusters without complex_values no_gpu=FALSE, infer GPU queues from host resources."""
    for qname, q in queues.items():
        if q.is_gpu_queue:
            continue
        q_hosts = [h for h in hosts.values() if qname in h.queues and h.queues[qname].usable]
        if q_hosts and all(h.has_gpu for h in q_hosts):
            q.inferred_gpu_queue = True


def fetch_accessible_queues(user):
    rc, out, err = run_cmd(["qstat", "-g", "c", "-U", user])
    if rc != 0:
        rc_fb, out_fb, err_fb = run_cmd(["qstat", "-g", "c"])
        if rc_fb != 0:
            raise RuntimeError("qstat -g c -U %s failed (rc=%d): %s" % (user, rc, err.strip() or err_fb.strip()))
        out = out_fb
    queues = parse_qstat_g_c(out)
    util = get_utility_queues()
    to_query = [
        q.name
        for q in queues.values()
        if safe_ident(q.name) and q.name not in util and (not q.is_pub or q.avail > 0 or q.used > 0)
    ]
    if to_query:
        rc2, out2, _ = run_cmd(["qconf", "-sq", ",".join(to_query)])
        if rc2 == 0:
            apply_qconf_sq(queues, out2)
    return queues


def parse_qhost(text):
    hosts = {}
    cur = None
    for line in text.splitlines():
        if not line.strip() or line.startswith("HOSTNAME") or line.startswith("---"):
            continue
        if not line[0].isspace():
            parts = line.split()
            if len(parts) < 6 or parts[0] == "global" or parts[1] == "-":
                cur = None
                continue
            try:
                ncpu = int(parts[2])
            except ValueError:
                cur = None
                continue
            try:
                load = float(parts[3])
            except ValueError:
                load = None
            cur = HostInfo(
                hostname=clean_text(parts[0], 80),
                ncpu=ncpu,
                load=load,
                mem_total_gb=parse_mem_gb(parts[4]),
                mem_used_gb=parse_mem_gb(parts[5]),
            )
            hosts[cur.hostname] = cur
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("Host Resource(s):"):
            s = s[len("Host Resource(s):"):].strip()
        if s.startswith(("hc:", "hf:", "hl:", "gc:", "gf:")):
            if "=" in s:
                k, v = s.split("=", 1)
                k = k.split(":", 1)[1].strip()
                v = v.strip()
                if k == "gpus":
                    try:
                        cur.free_gpus = int(round(float(v)))
                    except ValueError:
                        pass
                elif k == "gpu_type":
                    cur.gpu_type = clean_text(v, 40)
                elif k == "gpu_compute_capability":
                    try:
                        cur.gpu_c = float(v)
                    except ValueError:
                        pass
                elif k == "gpu_memory":
                    cur.gpu_mem_gb = parse_mem_gb(v)
                elif k == "mem_per_core":
                    cur.mem_per_core_gb = parse_mem_gb(v)
            continue
        parts = s.split()
        if len(parts) >= 3 and re.match(r"^\d+/\d+/\d+$", parts[2]):
            qname = parts[0]
            resv, used, tot = (int(x) for x in parts[2].split("/"))
            flags = parts[3] if len(parts) >= 4 else ""
            cur.queues[qname] = HostQueueInst(qname=qname, resv=resv, used=used, tot=tot, flags=flags)
    return hosts


def fetch_hosts():
    # Fall back gracefully on SGE clusters that do not define all optional GPU/memory complexes.
    attempts = [
        ["qhost", "-q", "-F", "gpus,gpu_type,gpu_compute_capability,gpu_memory,mem_per_core"],
        ["qhost", "-q", "-F", "gpus"],
        ["qhost", "-q"],
    ]
    last_err = ""
    last_rc = 1
    for cmd in attempts:
        rc, out, err = run_cmd(cmd)
        if rc == 0 and out.strip():
            return parse_qhost(out)
        last_rc, last_err = rc, err.strip()
    raise RuntimeError("qhost failed (rc=%d): %s" % (last_rc, last_err))


def parse_qstat_u(text, user):
    run_jobs = 0
    run_slots = 0
    run_users = Counter()
    run_slots_by_user = Counter()
    qw_lines = 0
    qw_tasks = 0
    qw_slots = 0
    qw_users = Counter()
    hqw_lines = 0
    hqw_tasks = 0
    hqw_users = Counter()
    eqw_lines = 0
    jobs_by_id = defaultdict(list)
    my_jobs = []

    for line in text.splitlines():
        parts = line.split()
        if not parts or not parts[0].isdigit() or len(parts) < 8:
            continue
        jid, prior, name, juser, state, date, time_s = parts[:7]
        rest = parts[7:]
        qhost_str = ""
        if "r" in state and rest and "@" in rest[0]:
            qhost_str = rest[0]
            slots = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 1
            ja = rest[2] if len(rest) > 2 else ""
        else:
            slots = int(rest[0]) if rest and rest[0].isdigit() else 1
            ja = rest[1] if len(rest) > 1 else ""

        rec = {
            "job_id": jid,
            "name": clean_text(name, 64),
            "user": clean_text(juser, 40),
            "state": clean_text(state, 12),
            "datetime": clean_text("%s %s" % (date, time_s), 32),
            "queue_host": clean_text(qhost_str, 80),
            "slots": slots,
            "ja": clean_text(ja, 40),
        }
        jobs_by_id[jid].append(rec)
        if juser == user:
            my_jobs.append(rec)

        if "E" in state:
            eqw_lines += 1
        elif "h" in state:
            nt = array_task_count(ja)
            hqw_lines += 1
            hqw_tasks += nt
            hqw_users[juser] += nt
        elif "r" in state and "d" not in state:
            run_jobs += 1
            run_slots += slots
            run_users[juser] += 1
            run_slots_by_user[juser] += slots
        elif "qw" in state:
            nt = array_task_count(ja)
            qw_lines += 1
            qw_tasks += nt
            qw_slots += nt * slots
            qw_users[juser] += nt

    return {
        "run_jobs": run_jobs,
        "run_slots": run_slots,
        "run_users": len(run_users),
        "run_slots_by_user": run_slots_by_user,
        "qw_lines": qw_lines,
        "qw_tasks": qw_tasks,
        "qw_slots": qw_slots,
        "qw_users": len(qw_users),
        "hqw_lines": hqw_lines,
        "hqw_tasks": hqw_tasks,
        "hqw_users": len(hqw_users),
        "eqw_lines": eqw_lines,
        "jobs_by_id": jobs_by_id,
        "my_jobs": my_jobs,
    }


def fetch_cluster_jobs(user):
    rc, out, err = run_cmd(["qstat", "-u", "*"])
    if rc != 0:
        raise RuntimeError("qstat -u '*' failed (rc=%d): %s" % (rc, err.strip()))
    return parse_qstat_u(out, user)


def parse_qstat_j_text(job_id, text):
    spec = JobSpec(job_id=job_id)
    in_sched = False
    for line in text.splitlines():
        if line.startswith("scheduling info:"):
            in_sched = True
            rest = clean_text(line.split(":", 1)[1], 200)
            if rest:
                spec.sched_info.append(rest)
            continue
        if in_sched:
            if line.startswith(" ") or line.startswith("\t"):
                cleaned = clean_text(line, 200)
                if cleaned:
                    spec.sched_info.append(cleaned)
                continue
            else:
                in_sched = False
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k == "owner":
            spec.owner = clean_text(v, 40)
        elif k == "project":
            spec.project = clean_text(v, 40)
        elif k == "job_name":
            spec.name = clean_text(v, 64)
        elif k == "submission_time":
            for fmt in ("%a %b %d %H:%M:%S %Y", "%m/%d/%Y %H:%M:%S"):
                try:
                    spec.submit_time = datetime.strptime(v, fmt)
                    spec.wait_minutes = max(0.0, (datetime.now() - spec.submit_time).total_seconds() / 60.0)
                    break
                except ValueError:
                    pass
        elif k == "parallel environment":
            m = re.match(r"^(\S+)\s+range:\s*(\d+)", v)
            if m:
                spec.pe = m.group(1)
                spec.slots = int(m.group(2))
        elif k == "hard resource_list":
            for item in v.split(","):
                if "=" in item:
                    rk, rv = item.split("=", 1)
                    rk, rv = rk.strip(), rv.strip()
                    spec.raw_resources[rk] = rv
                    if rk == "mem_per_core":
                        spec.mem_per_core_gb = parse_mem_gb(rv)
                    elif rk == "h_rt":
                        spec.h_rt_sec = parse_hrt_seconds(rv)
                    elif rk == "gpus":
                        try:
                            spec.gpus = int(float(rv))
                        except ValueError:
                            pass
                    elif rk == "gpu_type":
                        spec.gpu_type = rv
                    elif rk in ("gpu_c", "gpu_compute_capability"):
                        try:
                            spec.gpu_c = float(rv)
                        except ValueError:
                            pass
                    elif rk == "gpu_memory":
                        spec.gpu_mem_gb = parse_mem_gb(rv)
        elif k == "hard_queue_list":
            spec.hard_queues = [clean_text(q, 64) for q in v.split(",") if safe_ident(q.strip())]
        elif k in ("jid_predecessor_list", "jid_predecessor_list (req)"):
            spec.predecessors.extend(clean_text(x, 32) for x in v.split(",") if x.strip())
        elif k.lower().startswith("error reason"):
            spec.error_reasons.append(clean_text("%s: %s" % (k, v), 200))
    return spec


def fetch_qstat_j(job_id):
    rc, out, err = run_cmd(["qstat", "-j", job_id])
    if rc != 0:
        if "do not exist" in (out + err).lower():
            return None
        raise RuntimeError("qstat -j %s failed (rc=%d): %s" % (job_id, rc, err.strip()))
    return parse_qstat_j_text(job_id, out)


def queue_matches_spec(q, spec, utility_queues=None):
    util = DEFAULT_UTILITY_QUEUES if utility_queues is None else utility_queues
    if q.name in util:
        return False, "utility"
    if not q.is_batch:
        return False, "interactive-only"
    if spec.hard_queues and q.name not in spec.hard_queues:
        return False, "hard_queue_list"
    if spec.gpus > 0:
        if not q.is_gpu_queue:
            return False, "no-gpu-queue"
    else:
        if q.is_gpu_queue:
            return False, "gpu-only-queue"
    if spec.h_rt_sec is not None and q.h_rt_sec is not None:
        if spec.h_rt_sec > q.h_rt_sec:
            return False, "h_rt>%s" % fmt_hrt(q.h_rt_sec)
    if q.pe_list:
        if spec.pe:
            if spec.pe == "omp":
                allowed = {"omp", "omp%d" % spec.slots}
                if not any(p in q.pe_list for p in allowed):
                    return False, "pe_list(%s)" % ",".join(q.pe_list[:3])
            else:
                if spec.pe not in q.pe_list:
                    return False, "pe_list(%s)" % spec.pe
        else:
            if spec.slots == 1:
                if "omp" not in q.pe_list:
                    return False, "parallel-only-queue"
            else:
                allowed = {"omp", "omp%d" % spec.slots}
                if not any(p in q.pe_list for p in allowed):
                    return False, "pe-mismatch"
    if q.slots_per_node and spec.slots > q.slots_per_node and (not spec.pe or spec.pe.startswith("omp")):
        return False, "slots>%d" % q.slots_per_node
    return True, "ok"


def host_matches_spec(h, q, spec):
    qi = h.queues.get(q.name)
    if not qi or not qi.usable:
        return False, False, "queue-disabled"
    if spec.slots > qi.tot and (not spec.pe or spec.pe.startswith("omp")):
        return False, False, "host-slots<%d" % spec.slots
    if spec.mem_per_core_gb is not None:
        mpc = h.effective_mem_per_core
        if mpc is not None and mpc + 0.05 < spec.mem_per_core_gb:
            return False, False, "mem_per_core(%.1fG<%gG)" % (mpc, spec.mem_per_core_gb)
    if spec.gpus > 0:
        if not h.has_gpu:
            return False, False, "no-gpu"
        if spec.gpu_type and h.gpu_type and spec.gpu_type.upper() != h.gpu_type.upper():
            return False, False, "gpu_type(%s)" % h.gpu_type
        if spec.gpu_c is not None and h.gpu_c is not None and h.gpu_c + 1e-6 < spec.gpu_c:
            return False, False, "gpu_c(%s<%s)" % (h.gpu_c, spec.gpu_c)
        if spec.gpu_mem_gb is not None and h.gpu_mem_gb is not None and h.gpu_mem_gb + 0.1 < spec.gpu_mem_gb:
            return False, False, "gpu_mem(%.0fG<%gG)" % (h.gpu_mem_gb, spec.gpu_mem_gb)
    free_slots = h.free_slots_in(q.name)
    if free_slots < spec.slots:
        return True, False, "busy-slots"
    if spec.gpus > 0 and (h.free_gpus is None or h.free_gpus < spec.gpus):
        return True, False, "busy-gpus"
    return True, True, "free-now"


def evaluate_spec(spec, queues, hosts, utility_queues=None):
    eligible_queues = []
    eligible_hosts = set()
    free_hosts = set()
    free_gpus_on_eligible = 0
    free_slots_on_eligible = 0
    seen_free_gpu_hosts = set()
    seen_elig_hosts_slots = set()
    queue_breakdown = {}

    for qname, q in sorted(queues.items()):
        ok, _ = queue_matches_spec(q, spec, utility_queues=utility_queues)
        if not ok:
            continue
        q_elig = 0
        q_free = 0
        for h in hosts.values():
            if qname not in h.queues:
                continue
            eh, fn, _ = host_matches_spec(h, q, spec)
            if eh:
                q_elig += 1
                eligible_hosts.add(h.hostname)
                if h.hostname not in seen_elig_hosts_slots:
                    seen_elig_hosts_slots.add(h.hostname)
                    free_slots_on_eligible += h.free_slots_in(qname)
                if h.free_gpus and h.hostname not in seen_free_gpu_hosts:
                    seen_free_gpu_hosts.add(h.hostname)
                    free_gpus_on_eligible += h.free_gpus
                if fn:
                    q_free += 1
                    free_hosts.add(h.hostname)
        if q_elig > 0:
            eligible_queues.append(qname)
            queue_breakdown[qname] = (q_elig, q_free)

    return {
        "eligible_queues": eligible_queues,
        "eligible_nodes": len(eligible_hosts),
        "free_now_nodes": len(free_hosts),
        "free_slots_on_eligible": free_slots_on_eligible,
        "free_gpus_on_eligible": free_gpus_on_eligible,
        "queue_breakdown": queue_breakdown,
    }


def compute_counterfactuals(spec, base, queues, hosts, utility_queues=None):
    suggestions = []
    seen_keys = set()

    def try_alt(label, **changes):
        alt = spec.copy_with(**changes)
        key = (alt.slots, alt.pe, alt.mem_per_core_gb, alt.h_rt_sec, alt.gpus, alt.gpu_type, alt.gpu_c, alt.gpu_mem_gb)
        if key in seen_keys:
            return
        seen_keys.add(key)
        res = evaluate_spec(alt, queues, hosts, utility_queues=utility_queues)
        gain_free = res["free_now_nodes"] - base["free_now_nodes"]
        gain_elig = res["eligible_nodes"] - base["eligible_nodes"]
        if gain_free > 0 or (base["eligible_nodes"] == 0 and gain_elig > 0):
            suggestions.append(
                {
                    "change": label,
                    "eligible_nodes": res["eligible_nodes"],
                    "free_now_nodes": res["free_now_nodes"],
                    "gain_free": gain_free,
                    "gain_elig": gain_elig,
                    "queues": res["eligible_queues"][:6],
                }
            )

    if spec.mem_per_core_gb is not None:
        total_mem = spec.mem_per_core_gb * spec.slots
        if spec.mem_per_core_gb > 8.0:
            new_slots = max(spec.slots, int((total_mem + 7.999) // 8.0))
            if new_slots <= 32:
                try_alt(
                    "spread memory: %d slots x 8G/core (same ~%.0fG total)" % (new_slots, total_mem),
                    slots=new_slots,
                    mem_per_core_gb=8.0,
                    pe="omp" if new_slots > 1 else spec.pe,
                )
            try_alt("mem_per_core=8G (same slots)", mem_per_core_gb=8.0)
        if spec.mem_per_core_gb > 4.0:
            try_alt("mem_per_core=4G (same slots)", mem_per_core_gb=4.0)

    if spec.h_rt_sec is not None:
        if spec.h_rt_sec > 240 * 3600:
            try_alt("h_rt<=240h", h_rt_sec=240 * 3600)
        if spec.h_rt_sec > 120 * 3600:
            try_alt("h_rt<=120h", h_rt_sec=120 * 3600)
        if spec.h_rt_sec > 48 * 3600:
            try_alt("h_rt<=48h", h_rt_sec=48 * 3600)
        if spec.h_rt_sec > 12 * 3600:
            try_alt("h_rt<=12h", h_rt_sec=12 * 3600)

    if spec.gpus > 0:
        if spec.gpu_type:
            try_alt("drop gpu_type=%s" % spec.gpu_type, gpu_type=None)
        if spec.gpu_c is not None and spec.gpu_c > 8.0:
            try_alt("lower gpu_c %s->8.0" % spec.gpu_c, gpu_c=8.0)
        if spec.gpu_c is not None and spec.gpu_c > 7.0:
            try_alt("lower gpu_c %s->7.0" % spec.gpu_c, gpu_c=7.0)
        if spec.gpu_mem_gb is not None and spec.gpu_mem_gb > 48.0:
            try_alt("lower gpu_memory %gG->48G" % spec.gpu_mem_gb, gpu_mem_gb=48.0)
        if spec.gpus > 1:
            try_alt("gpus=1", gpus=1)

    if spec.gpus == 0:
        if spec.slots > 16:
            try_alt("slots=16 (-pe omp 16)", slots=16, pe="omp")
        elif spec.slots > 8:
            try_alt("slots=8 (-pe omp 8)", slots=8, pe="omp")
        elif spec.slots > 4:
            try_alt("slots=4", slots=4, pe="omp")
        elif spec.slots == 1:
            try_alt("slots=2 (-pe omp 2)", slots=2, pe="omp")
        if spec.slots not in (8, 16) and base["free_now_nodes"] == 0:
            try_alt("slots=16 (-pe omp 16)", slots=16, pe="omp")
            try_alt("slots=8 (-pe omp 8)", slots=8, pe="omp")
    else:
        if spec.slots > 8:
            try_alt("slots=8 on GPU", slots=8, pe="omp")
        elif spec.slots > 4:
            try_alt("slots=4 on GPU", slots=4, pe="omp")

    suggestions.sort(key=lambda x: (x["gain_free"], x["gain_elig"]), reverse=True)
    return suggestions[:5]


def cmd_overview(user, as_json):
    queues = fetch_accessible_queues(user)
    hosts = fetch_hosts()
    infer_gpu_queues(queues, hosts)
    jobs = fetch_cluster_jobs(user)
    util = get_utility_queues()

    total_nodes = len(hosts)
    idle_nodes = sum(1 for h in hosts.values() if h.load is not None and h.load < 0.5)

    cpu_general = []
    cpu_gated = []
    cpu_interactive = []
    cpu_mpi = []
    gpu_queues = []
    pub_active = []
    pub_disabled_count = 0

    for q in sorted(queues.values(), key=lambda x: x.name):
        if q.name in util:
            continue
        if q.is_pub:
            if q.avail > 0 or q.used > 0:
                pub_active.append(q)
            else:
                pub_disabled_count += 1
            continue
        if q.is_gpu_queue:
            gpu_queues.append(q)
        elif not q.is_batch:
            cpu_interactive.append(q)
        elif q.is_mpi_only:
            cpu_mpi.append(q)
        elif q.is_general_omp:
            cpu_general.append(q)
        else:
            cpu_gated.append(q)

    gpu_rows = []
    total_shared_free_gpus = 0
    total_shared_gpu_nodes = 0
    total_shared_gpu_nodes_with_free = 0
    seen_gpu_hosts = set()
    for q in gpu_queues:
        q_hosts = [h for h in hosts.values() if q.name in h.queues and h.queues[q.name].usable]
        free_g = sum(h.free_gpus or 0 for h in q_hosts)
        nodes_w_free = sum(1 for h in q_hosts if (h.free_gpus or 0) >= 1)
        free_slots = sum(h.free_slots_in(q.name) for h in q_hosts)
        gtypes = sorted({h.gpu_type for h in q_hosts if h.gpu_type})
        mpcs = sorted({int(round(h.effective_mem_per_core)) for h in q_hosts if h.effective_mem_per_core})
        gmems = sorted({int(round(h.gpu_mem_gb)) for h in q_hosts if h.gpu_mem_gb})
        gcs = sorted({h.gpu_c for h in q_hosts if h.gpu_c})
        for h in q_hosts:
            if h.hostname not in seen_gpu_hosts:
                seen_gpu_hosts.add(h.hostname)
                total_shared_gpu_nodes += 1
                total_shared_free_gpus += h.free_gpus or 0
                if (h.free_gpus or 0) >= 1:
                    total_shared_gpu_nodes_with_free += 1
        gpu_rows.append(
            {
                "queue": q.name,
                "gpu_type": "/".join(gtypes) or "?",
                "free_gpus": free_g,
                "nodes_free": nodes_w_free,
                "nodes_total": len(q_hosts),
                "slots_used": q.used,
                "slots_avail": q.avail,
                "free_slots_live": free_slots,
                "mem_per_core_g": mpcs,
                "gpu_mem_g": gmems,
                "gpu_c": gcs,
                "h_rt": fmt_hrt(q.h_rt_sec),
            }
        )

    gen_qnames = {q.name for q in cpu_general}
    gen_hosts = {}
    for h in hosts.values():
        best_free = 0
        matched = False
        for qn in gen_qnames:
            if qn in h.queues and h.queues[qn].usable:
                matched = True
                best_free = max(best_free, h.free_slots_in(qn))
        if matched:
            gen_hosts[h.hostname] = (h, best_free)

    gen_used = sum(q.used for q in cpu_general)
    gen_avail = sum(q.avail for q in cpu_general)
    gen_pct = (100.0 * gen_used / float(gen_used + gen_avail)) if (gen_used + gen_avail) else 0.0

    fit_counts = {k: sum(1 for _, fs in gen_hosts.values() if fs >= k) for k in (1, 4, 8, 16)}
    mem_tiers = {
        ">=4G": sum(fs for h, fs in gen_hosts.values() if (h.effective_mem_per_core or 0) >= 3.9),
        ">=8G": sum(fs for h, fs in gen_hosts.values() if (h.effective_mem_per_core or 0) >= 7.9),
        ">=12G": sum(fs for h, fs in gen_hosts.values() if (h.effective_mem_per_core or 0) >= 11.9),
    }

    gpu_used = sum(q.used for q in gpu_queues)
    gpu_avail = sum(q.avail for q in gpu_queues)
    gpu_pct = (100.0 * gpu_used / float(gpu_used + gpu_avail)) if (gpu_used + gpu_avail) else 0.0

    def pressure_label(pct, free_slots):
        if pct < 50 and free_slots >= 100:
            return "LIGHT"
        if pct < 80 and free_slots >= 40:
            return "MODERATE"
        if pct < 93 and free_slots >= 16:
            return "BUSY"
        return "CROWDED"

    cpu_verdict = pressure_label(gen_pct, gen_avail) if cpu_general else "NONE"
    if not gpu_queues:
        gpu_verdict = "NONE"
    elif total_shared_free_gpus >= 20 and gpu_pct < 50:
        gpu_verdict = "LIGHT"
    elif total_shared_free_gpus >= 8:
        gpu_verdict = "MODERATE"
    elif total_shared_free_gpus >= 2:
        gpu_verdict = "BUSY"
    else:
        gpu_verdict = "CROWDED"

    my_r = [j for j in jobs["my_jobs"] if "r" in j["state"] and "d" not in j["state"]]
    my_qw = [j for j in jobs["my_jobs"] if j["state"] == "qw"]
    my_hqw = [j for j in jobs["my_jobs"] if "h" in j["state"] and "E" not in j["state"]]
    my_eqw = [j for j in jobs["my_jobs"] if "E" in j["state"]]

    data = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": user,
        "verdict": {"cpu_omp": cpu_verdict, "gpu_shared": gpu_verdict},
        "cluster": {
            "nodes_total": total_nodes,
            "nodes_idle": idle_nodes,
            "running_jobs": jobs["run_jobs"],
            "running_slots": jobs["run_slots"],
            "running_users": jobs["run_users"],
            "qw_lines": jobs["qw_lines"],
            "qw_tasks": jobs["qw_tasks"],
            "qw_slots": jobs["qw_slots"],
            "qw_users": jobs["qw_users"],
            "hqw_lines": jobs["hqw_lines"],
            "hqw_tasks": jobs["hqw_tasks"],
            "eqw_lines": jobs["eqw_lines"],
        },
        "my_jobs": {
            "running": len(my_r),
            "running_slots": sum(j["slots"] for j in my_r),
            "qw": len(my_qw),
            "qw_ids": [j["job_id"] for j in my_qw],
            "hqw": len(my_hqw),
            "eqw": len(my_eqw),
            "eqw_ids": [j["job_id"] for j in my_eqw],
        },
        "cpu_general_omp": {
            "used": gen_used,
            "avail": gen_avail,
            "util_pct": round(gen_pct, 1),
            "nodes_fit_slots": fit_counts,
            "free_slots_by_mem_per_core": mem_tiers,
            "queues": [
                {"queue": q.name, "used": q.used, "avail": q.avail, "h_rt": fmt_hrt(q.h_rt_sec)}
                for q in cpu_general
            ],
        },
        "cpu_width_gated": [
            {
                "queue": q.name,
                "pe": ",".join(p for p in q.pe_list if p.startswith("omp")),
                "used": q.used,
                "avail": q.avail,
                "h_rt": fmt_hrt(q.h_rt_sec),
            }
            for q in cpu_gated
        ],
        "gpu_shared": {
            "free_gpus": total_shared_free_gpus,
            "nodes_with_free_gpu": total_shared_gpu_nodes_with_free,
            "nodes_total": total_shared_gpu_nodes,
            "slots_used": gpu_used,
            "slots_avail": gpu_avail,
            "util_pct": round(gpu_pct, 1),
            "queues": gpu_rows,
        },
        "cpu_mpi_only": [{"queue": q.name, "used": q.used, "avail": q.avail} for q in cpu_mpi],
        "cpu_interactive": [{"queue": q.name, "used": q.used, "avail": q.avail} for q in cpu_interactive],
        "pub_active": [{"queue": q.name, "used": q.used, "avail": q.avail} for q in pub_active],
    }

    if as_json:
        print(json.dumps(data, indent=2))
        return 0

    print(
        "SGE Queue Check (%s, user=%s) | CPU-omp: %s (%.0f%% used, %d free) | GPU-shared: %s (%d free GPUs, %.0f%% slots)"
        % (data["timestamp"], user, cpu_verdict, gen_pct, gen_avail, gpu_verdict, total_shared_free_gpus, gpu_pct)
    )
    print(
        "Cluster: %d/%d nodes near-idle (%.0f%%) | running %d jobs (%d slots, %d users) | "
        "pending qw=%d (%d tasks, %d users), hqw=%d (%d held), Eqw=%d"
        % (
            idle_nodes,
            total_nodes,
            100.0 * idle_nodes / max(total_nodes, 1),
            jobs["run_jobs"],
            jobs["run_slots"],
            jobs["run_users"],
            jobs["qw_lines"],
            jobs["qw_tasks"],
            jobs["qw_users"],
            jobs["hqw_lines"],
            jobs["hqw_tasks"],
            jobs["eqw_lines"],
        )
    )
    my_bits = ["r=%d (%d slots)" % (len(my_r), sum(j["slots"] for j in my_r)), "qw=%d" % len(my_qw), "hqw=%d" % len(my_hqw)]
    if my_eqw:
        my_bits.append("Eqw=%d [%s]" % (len(my_eqw), ",".join(j["job_id"] for j in my_eqw[:5])))
    if my_qw:
        my_bits.append("qw_ids=[%s]" % ",".join(j["job_id"] for j in my_qw[:5]))
    print("Your jobs (%s): %s" % (user, ", ".join(my_bits)))

    if cpu_general:
        print("\nShared CPU -- general batch (1-slot or -pe omp N):")
        q_parts = []
        for q in cpu_general:
            pct = (100.0 * q.used / float(q.used + q.avail)) if (q.used + q.avail) else 0.0
            q_parts.append("%s:%d free/%d (%.0f%%, %s)" % (q.name, q.avail, q.used + q.avail, pct, fmt_hrt(q.h_rt_sec)))
        print("  " + " | ".join(q_parts))
        print(
            "  Physical nodes ready now (%d total): >=1 slot: %d, >=4: %d, >=8: %d, >=16: %d | "
            "free slots by mem/core: >=4G:%d >=8G:%d >=12G:%d"
            % (len(gen_hosts), fit_counts[1], fit_counts[4], fit_counts[8], fit_counts[16], mem_tiers[">=4G"], mem_tiers[">=8G"], mem_tiers[">=12G"])
        )

    if cpu_gated:
        print("\nShared CPU -- width-gated / high-mem (requires exact -pe omp N):")
        g_parts = []
        for q in cpu_gated:
            pe_s = "/".join(p for p in q.pe_list if p.startswith("omp"))[:14]
            g_parts.append("%s(%s):%d free/%d (%s)" % (q.name, pe_s, q.avail, q.used + q.avail, fmt_hrt(q.h_rt_sec)))
        for i in range(0, len(g_parts), 4):
            print("  " + " | ".join(g_parts[i : i + 4]))

    if gpu_rows:
        print(
            "\nShared GPU batch (%d free GPUs across %d/%d nodes; slots %d used / %d avail):"
            % (total_shared_free_gpus, total_shared_gpu_nodes_with_free, total_shared_gpu_nodes, gpu_used, gpu_avail)
        )
        print("  %-8s %-10s %7s %7s %9s %9s %7s %6s %5s" % ("queue", "gpu_type", "freeGPU", "nodes", "slotsFree", "mem/core", "gpuMem", "gpu_c", "h_rt"))
        for r in gpu_rows:
            mpc_s = "/".join("%dG" % x for x in r["mem_per_core_g"]) or "?"
            gmem_s = "/".join("%dG" % x for x in r["gpu_mem_g"]) or "?"
            gc_s = "/".join("%.1f" % x for x in r["gpu_c"]) or "?"
            print(
                "  %-8s %-10s %7d %3d/%-3d %9d %9s %7s %6s %5s"
                % (r["queue"], r["gpu_type"], r["free_gpus"], r["nodes_free"], r["nodes_total"], r["slots_avail"], mpc_s, gmem_s, gc_s, r["h_rt"])
            )

    extras = []
    if cpu_interactive:
        extras.append("interactive-only: " + ", ".join("%s(%d free)" % (q.name, q.avail) for q in cpu_interactive))
    if cpu_mpi:
        extras.append("MPI-only (not omp): " + ", ".join("%s(%d free)" % (q.name, q.avail) for q in cpu_mpi))
    if pub_active:
        extras.append("open -pub: " + ", ".join("%s(%d free)" % (q.name, q.avail) for q in pub_active))
    elif pub_disabled_count:
        extras.append("-pub backfill: 0 open (%d disabled)" % pub_disabled_count)
    if extras:
        print("\nOther accessible queues: " + " | ".join(extras))
    return 0


def diagnose_one_job(job_id, user, queues, hosts, jobs, as_json):
    recs = jobs["jobs_by_id"].get(job_id, [])
    if not recs:
        res = {
            "job_id": job_id,
            "verdict": "NOT_IN_QUEUE",
            "message": "Job %s is not in qstat (finished, deleted, or invalid ID). Check: qacct -j %s" % (job_id, job_id),
        }
        if not as_json:
            print("[%s] NOT_IN_QUEUE -- not in qstat (check: qacct -j %s)" % (job_id, job_id))
        return 0, res

    states = sorted({r["state"] for r in recs})
    juser = recs[0]["user"]
    jname = recs[0]["name"]

    if all("r" in s and "E" not in s for s in states):
        qhosts = sorted({r["queue_host"] for r in recs if r["queue_host"]})
        res = {
            "job_id": job_id,
            "name": jname,
            "user": juser,
            "state": ",".join(states),
            "verdict": "RUNNING",
            "slots": sum(r["slots"] for r in recs),
            "queues": qhosts[:5],
        }
        if not as_json:
            extra = (" (+%d more)" % (len(qhosts) - 3)) if len(qhosts) > 3 else ""
            print("[%s] RUNNING (%s, user=%s, %d slots) on %s%s" % (job_id, jname, juser, res["slots"], ", ".join(qhosts[:3]), extra))
        return 0, res

    spec = fetch_qstat_j(job_id) or JobSpec(job_id=job_id, owner=juser, name=jname)
    spec.state = ",".join(states)

    if any("E" in s for s in states):
        res = {
            "job_id": job_id,
            "name": jname,
            "user": juser,
            "state": spec.state,
            "verdict": "UNRUNNABLE_ERROR_STATE",
            "error_reasons": spec.error_reasons,
            "action": "Fix the error (often a missing path/workdir), then qdel %s and resubmit." % job_id,
        }
        if not as_json:
            print("[%s] UNRUNNABLE [ERROR STATE: %s] (%s, user=%s)" % (job_id, spec.state, jname, juser))
            for e in spec.error_reasons[:5]:
                print("  " + e)
            print("  Action: " + res["action"])
        return 2, res

    if any("h" in s for s in states) and not any(s == "qw" for s in states):
        res = {
            "job_id": job_id,
            "name": jname,
            "user": juser,
            "state": spec.state,
            "verdict": "HELD_DEPENDENCY",
            "predecessors": spec.predecessors,
            "wait_minutes": round(spec.wait_minutes, 1) if spec.wait_minutes is not None else None,
        }
        if not as_json:
            preds = ", ".join(spec.predecessors) if spec.predecessors else "manual -h hold"
            print("[%s] HELD [%s] (%s, user=%s) -- waiting on: %s" % (job_id, spec.state, jname, juser, preds))
        return 0, res

    qalter_msg = None
    qalter_unrunnable = False
    if juser == user and JOB_ID_RE.match(job_id):
        rc, out, err = run_cmd(["qalter", "-w", "v", job_id])
        combined = (out + "\n" + err).strip()
        if "no suitable queues" in combined:
            qalter_unrunnable = True
        qalter_msg = [clean_text(ln, 200) for ln in combined.splitlines() if clean_text(ln, 200)][-4:]

    util = get_utility_queues()
    ev = evaluate_spec(spec, queues, hosts, utility_queues=util)
    alts = (
        compute_counterfactuals(spec, ev, queues, hosts, utility_queues=util)
        if (ev["free_now_nodes"] == 0 or qalter_unrunnable)
        else []
    )
    owner_running_slots = jobs["run_slots_by_user"].get(juser, 0)
    wait_m = spec.wait_minutes

    req_desc = ["slots=%d (%s)" % (spec.slots, spec.pe if spec.pe else "serial")]
    if spec.mem_per_core_gb is not None:
        req_desc.append("mem_per_core=%gG" % spec.mem_per_core_gb)
    if spec.h_rt_sec is not None:
        req_desc.append("h_rt=%s" % fmt_hrt(spec.h_rt_sec))
    if spec.gpus > 0:
        gbit = "gpus=%d" % spec.gpus
        if spec.gpu_type:
            gbit += "(%s)" % spec.gpu_type
        if spec.gpu_c is not None:
            gbit += ",gpu_c>=%s" % spec.gpu_c
        if spec.gpu_mem_gb is not None:
            gbit += ",gpu_mem>=%gG" % spec.gpu_mem_gb
        req_desc.append(gbit)
    if spec.hard_queues:
        req_desc.append("queue=%s" % ",".join(spec.hard_queues))

    if qalter_unrunnable or ev["eligible_nodes"] == 0:
        verdict = "UNRUNNABLE_INVALID_REQUEST"
        exit_code = 3
        reason = (
            "qalter -w v reported 'no suitable queues'"
            if qalter_unrunnable
            else "0 accessible nodes match the requested hardware/PE/walltime"
        )
    elif ev["free_now_nodes"] == 0 and any(a["gain_free"] >= 2 for a in alts):
        verdict = "STARVED_BY_REQUEST_ON_IDLE_NODES"
        exit_code = 4
        reason = (
            "0/%d matching nodes are free right now, while relaxing a single constraint unlocks "
            "currently-free nodes (not pure queue congestion)." % ev["eligible_nodes"]
        )
    elif ev["free_now_nodes"] == 0:
        verdict = "WAITING_QUEUE_PRESSURE"
        exit_code = 0
        reason = (
            "Request is valid (%d matching accessible nodes across %s), all currently busy (0 free for this size); "
            "cluster qw=%d (%d tasks), %s running %d slots."
            % (
                ev["eligible_nodes"],
                ",".join(ev["eligible_queues"][:6]),
                jobs["qw_lines"],
                jobs["qw_tasks"],
                juser,
                owner_running_slots,
            )
        )
    else:
        verdict = "WAITING_ELIGIBLE_NODES_FREE"
        exit_code = 0
        if wait_m is not None and wait_m < 3.0:
            reason = (
                "%d/%d matching nodes are free right now; job waited only %.1f min (normal SGE dispatch cycle)."
                % (ev["free_now_nodes"], ev["eligible_nodes"], wait_m)
            )
        elif wait_m is not None:
            reason = (
                "%d/%d matching nodes appear free right now (waited %.1f min); check fairshare/account load "
                "(%s has %d slots running), cluster qw=%d, or node-level mem_free/scratch limits."
                % (ev["free_now_nodes"], ev["eligible_nodes"], wait_m, juser, owner_running_slots, jobs["qw_lines"])
            )
        else:
            reason = "%d/%d matching nodes appear free right now." % (ev["free_now_nodes"], ev["eligible_nodes"])

    useful_sched = [
        s for s in spec.sched_info if "collecting of scheduler job information is turned off" not in s.lower()
    ]
    res = {
        "job_id": job_id,
        "name": jname,
        "user": juser,
        "state": spec.state,
        "wait_minutes": round(wait_m, 1) if wait_m is not None else None,
        "request": ", ".join(req_desc),
        "verdict": verdict,
        "reason": reason,
        "eligible_queues": ev["eligible_queues"],
        "eligible_nodes": ev["eligible_nodes"],
        "free_now_nodes": ev["free_now_nodes"],
        "owner_running_slots": owner_running_slots,
        "cluster_qw_lines": jobs["qw_lines"],
        "qalter_w_v": qalter_msg,
        "counterfactuals": alts,
        "scheduling_info": useful_sched[:5],
    }

    if not as_json:
        wtxt = (", waited %.1fm" % wait_m) if wait_m is not None else ""
        print("[%s] %s (%s, user=%s, state=%s%s)" % (job_id, verdict, jname, juser, spec.state, wtxt))
        print("  Request: " + ", ".join(req_desc))
        print(
            "  Live match: %d/%d accessible nodes free right now (queues: %s)"
            % (ev["free_now_nodes"], ev["eligible_nodes"], ", ".join(ev["eligible_queues"][:8]) or "NONE")
        )
        print("  Diagnosis: " + reason)
        if qalter_msg and qalter_unrunnable:
            print("  qalter -w v:")
            for ln in qalter_msg:
                print("    " + ln)
        elif qalter_msg:
            print("  qalter -w v: " + qalter_msg[-1])
        if alts:
            print("  Idle nodes unlocked by relaxing one constraint:")
            for a in alts[:3]:
                print(
                    "    - %s -> %d/%d free now (+%d free nodes; queues: %s)"
                    % (a["change"], a["free_now_nodes"], a["eligible_nodes"], a["gain_free"], ",".join(a["queues"]))
                )
        if useful_sched:
            print("  qstat -j scheduling info: " + " | ".join(useful_sched[:2]))
    return exit_code, res


def cmd_plan(args, user):
    queues = fetch_accessible_queues(user)
    hosts = fetch_hosts()
    infer_gpu_queues(queues, hosts)
    util = get_utility_queues()
    spec = JobSpec(
        slots=args.slots,
        pe=args.pe if args.pe else ("omp" if args.slots > 1 else None),
        mem_per_core_gb=parse_mem_gb(args.mem) if args.mem else None,
        h_rt_sec=parse_hrt_seconds(args.hrt) if args.hrt else None,
        gpus=args.gpus,
        gpu_type=args.gpu_type,
        gpu_c=args.gpu_c,
        gpu_mem_gb=parse_mem_gb(args.gpu_mem) if args.gpu_mem else None,
        hard_queues=[q.strip() for q in args.queue.split(",") if q.strip()] if args.queue else [],
    )
    ev = evaluate_spec(spec, queues, hosts, utility_queues=util)
    show_alts = (
        ev["free_now_nodes"] <= 4
        or (spec.gpus > 0 and spec.mem_per_core_gb is not None and spec.mem_per_core_gb > 8.0)
    )
    alts = compute_counterfactuals(spec, ev, queues, hosts, utility_queues=util) if show_alts else []

    if ev["eligible_nodes"] == 0:
        verdict = "UNRUNNABLE_NO_MATCHING_NODES"
        rc = 3
    elif ev["free_now_nodes"] == 0 and any(a["gain_free"] >= 2 for a in alts):
        verdict = "BOTTLENECKED_ON_IDLE_NODES"
        rc = 4
    elif ev["free_now_nodes"] == 0:
        verdict = "VALID_BUT_BUSY_NOW"
        rc = 0
    else:
        verdict = "READY_NOW"
        rc = 0

    req_desc = ["slots=%d (%s)" % (spec.slots, spec.pe if spec.pe else "serial")]
    if spec.mem_per_core_gb is not None:
        req_desc.append("mem_per_core=%gG" % spec.mem_per_core_gb)
    if spec.h_rt_sec is not None:
        req_desc.append("h_rt=%s" % fmt_hrt(spec.h_rt_sec))
    if spec.gpus > 0:
        req_desc.append("gpus=%d" % spec.gpus)
        if spec.gpu_type:
            req_desc.append("gpu_type=%s" % spec.gpu_type)
        if spec.gpu_c is not None:
            req_desc.append("gpu_c>=%s" % spec.gpu_c)
        if spec.gpu_mem_gb is not None:
            req_desc.append("gpu_mem>=%gG" % spec.gpu_mem_gb)

    out = {"verdict": verdict, "request": ", ".join(req_desc), "counterfactuals": alts}
    out.update(ev)
    if args.json:
        print(json.dumps(out, indent=2))
        return rc

    print("Plan Check [%s]: %s" % (verdict, ", ".join(req_desc)))
    print(
        "  Matching accessible nodes: %d/%d can accept this RIGHT NOW (queues: %s)"
        % (ev["free_now_nodes"], ev["eligible_nodes"], ", ".join(ev["eligible_queues"]) or "NONE")
    )
    if ev["queue_breakdown"]:
        qb = ["%s:%d/%d" % (qn, fn, en) for qn, (en, fn) in sorted(ev["queue_breakdown"].items())]
        print("  Per-queue (free_now/eligible nodes): " + ", ".join(qb))
    if alts:
        print("  Better options right now:")
        for a in alts[:3]:
            print(
                "    - %s -> %d/%d free now (+%d free nodes; queues: %s)"
                % (a["change"], a["free_now_nodes"], a["eligible_nodes"], a["gain_free"], ",".join(a["queues"]))
            )
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Grid Engine (SGE) queue crowdedness checker, task planner, and job-wait diagnoser."
    )
    parser.add_argument("job_id", nargs="?", help="Numeric job ID to diagnose (waiting vs starved vs unrunnable)")
    parser.add_argument("--job", "-j", dest="job_opt", help="Numeric job ID to diagnose")
    parser.add_argument("--mine", action="store_true", help="Diagnose all of your queued/error jobs")
    parser.add_argument("--limit", type=int, default=20, help="[--mine] Max pending jobs to diagnose (default: 20, max: 100)")
    parser.add_argument("--plan", action="store_true", help="Dry-run a planned resource request against live nodes")
    parser.add_argument("--slots", type=int, default=1, help="[--plan] CPU slots (default: 1)")
    parser.add_argument("--pe", default=None, help="[--plan] Parallel environment (default: omp if slots>1)")
    parser.add_argument("--mem", default=None, help="[--plan] mem_per_core, e.g. 8G")
    parser.add_argument("--hrt", default=None, help="[--plan] Walltime h_rt, e.g. 12:00:00 or 24h")
    parser.add_argument("--gpus", type=int, default=0, help="[--plan] Number of GPUs (default: 0)")
    parser.add_argument("--gpu-type", default=None, help="[--plan] GPU type, e.g. L40S, A40, A100, H200")
    parser.add_argument("--gpu-c", type=float, default=None, help="[--plan] Min GPU compute capability, e.g. 8.0")
    parser.add_argument("--gpu-mem", default=None, help="[--plan] Min GPU memory, e.g. 40G")
    parser.add_argument("--queue", default=None, help="[--plan] Comma-separated explicit queue(s)")
    parser.add_argument("--user", default=os.environ.get("USER") or getpass.getuser(), help="User for accessible queues")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if not USER_RE.match(args.user) or args.user.startswith("-"):
        print("qcheck usage error: invalid --user value", file=sys.stderr)
        return 64
    if args.slots < 1 or args.gpus < 0 or args.limit < 1 or args.limit > MAX_MINE_LIMIT:
        print("qcheck usage error: --slots >= 1, --gpus >= 0, and 1 <= --limit <= %d required" % MAX_MINE_LIMIT, file=sys.stderr)
        return 64
    if args.pe is not None and not safe_ident(args.pe):
        print("qcheck usage error: invalid --pe value", file=sys.stderr)
        return 64
    if args.gpu_type is not None and not safe_ident(args.gpu_type):
        print("qcheck usage error: invalid --gpu-type value", file=sys.stderr)
        return 64
    if args.queue is not None:
        qlist = [q.strip() for q in args.queue.split(",") if q.strip()]
        if not qlist or not all(safe_ident(q) for q in qlist):
            print("qcheck usage error: invalid --queue value", file=sys.stderr)
            return 64

    target_job = args.job_opt or args.job_id
    if target_job is not None and not JOB_ID_RE.match(target_job):
        print("qcheck usage error: job_id must be numeric", file=sys.stderr)
        return 64

    try:
        if args.plan:
            return cmd_plan(args, args.user)
        if target_job:
            queues = fetch_accessible_queues(args.user)
            hosts = fetch_hosts()
            infer_gpu_queues(queues, hosts)
            jobs = fetch_cluster_jobs(args.user)
            rc, res = diagnose_one_job(target_job, args.user, queues, hosts, jobs, args.json)
            if args.json:
                print(json.dumps(res, indent=2))
            return rc
        if args.mine:
            queues = fetch_accessible_queues(args.user)
            hosts = fetch_hosts()
            infer_gpu_queues(queues, hosts)
            jobs = fetch_cluster_jobs(args.user)
            pending_ids = sorted(
                {j["job_id"] for j in jobs["my_jobs"] if "r" not in j["state"] or "E" in j["state"]}
            )
            if not pending_ids:
                out = {"user": args.user, "pending_jobs": [], "message": "No pending or error jobs."}
                if args.json:
                    print(json.dumps(out, indent=2))
                else:
                    r_cnt = sum(1 for j in jobs["my_jobs"] if "r" in j["state"])
                    print("No pending/error jobs for %s (%d running)." % (args.user, r_cnt))
                return 0
            worst_rc = 0
            results = []
            truncated = max(0, len(pending_ids) - args.limit)
            for jid in pending_ids[: args.limit]:
                if not JOB_ID_RE.match(jid):
                    continue
                rc, res = diagnose_one_job(jid, args.user, queues, hosts, jobs, args.json)
                results.append(res)
                if rc > worst_rc:
                    worst_rc = rc
            if args.json:
                print(json.dumps({"user": args.user, "pending_jobs": results, "truncated": truncated}, indent=2))
            elif truncated:
                print("... (%d more pending jobs omitted; pass --limit N or a specific JOBID)" % truncated)
            return worst_rc
        return cmd_overview(args.user, args.json)
    except RuntimeError as e:
        print("qcheck error: %s" % e, file=sys.stderr)
        return 5


if __name__ == "__main__":
    sys.exit(main())
