#!/bin/bash
# Smart SGE job waiter: stops immediately on Eqw, validates plain qw at 5 min with `qalter -w v`, diagnoses qw at max_qw.
# Usage: qwait.sh JOBID [poll_seconds=60] [max_qw_minutes=20]
# Exit: 0 left queue, 2 error state (E/Eqw), 3 unrunnable request, 4 still qw at max_qw, 5 qstat keeps failing (job
# state unknown), 64 usage error. The poll interval is at least 10 s.
id=${1:-}; poll=${2:-60}; maxqw=${3:-20}
case "$id" in ''|*[!0-9]*) echo "usage: qwait.sh JOBID [poll_seconds] [max_qw_minutes]"; exit 64 ;; esac
for n in "$poll" "$maxqw"; do
  case "$n" in ''|*[!0-9]*|??????*) echo "poll_seconds and max_qw_minutes must be whole numbers"; exit 64 ;; esac
done
poll=$((10#$poll)); maxqw=$((10#$maxqw)); [ "$poll" -ge 10 ] || poll=10
t0=$(date +%s); validated=0; held_said=0; qfail=0
while :; do
  # A failed qstat says nothing about the job: never read it as "left the queue".
  if ! qout=$(qstat -u "${USER:-$(id -un)}" 2>/dev/null); then
    qfail=$((qfail + 1))
    if [ "$qfail" -ge 5 ]; then
      echo "$(date '+%F %T') qstat failed $qfail times in a row; state of job $id is UNKNOWN"
      exit 5
    fi
    sleep "$poll"; continue
  fi
  qfail=0
  st=$(printf '%s\n' "$qout" | awk -v id="$id" '$1==id {print $5}' | sort -u | tr '\n' ' ')
  now=$(date '+%F %T'); mins=$(( ($(date +%s) - t0) / 60 ))
  if [ -z "$st" ]; then
    echo "$now job $id left the queue after ${mins} min. Exit status:"
    timeout 120 qacct -j "$id" 2>/dev/null | grep -E '^(exit_status|failed|maxvmem|ru_wallclock|cpu) ' \
      || echo "  (qacct has no record yet; read the job log)"
    exit 0
  fi
  if [[ "$st" == *E* ]]; then
    echo "$now job $id is in an ERROR state ($st). Reason:"
    qstat -j "$id" 2>/dev/null | grep -iE '^error|error reason' | head -5
    echo "Fix the cause, then qdel $id and resubmit."
    exit 2
  fi
  if [[ "$st" == *h* ]]; then
    [ "$held_said" = 0 ] && { echo "$now job $id is held ($st); waiting without validation"; held_said=1; }
    t0=$(date +%s)
  elif [[ "$st" == *qw* ]]; then
    if [ "$validated" = 0 ] && [ "$mins" -ge 5 ]; then
      validated=1
      v=$(qalter -w v "$id" 2>&1)
      if printf '%s\n' "$v" | grep -q 'no suitable queues'; then
        echo "$now job $id can NOT run as requested (qalter -w v: no suitable queues):"
        printf '%s\n' "$v" | tail -4
        echo "Fix memory/h_rt/PE, then qdel $id and resubmit."
        exit 3
      fi
      echo "$now job $id still qw after ${mins} min; request valid ($(printf '%s\n' "$v" | tail -1)): $(qstat -u '*' -s p 2>/dev/null | tail -n +3 | wc -l) jobs pending cluster-wide"
    fi
    if [ "$mins" -ge "$maxqw" ]; then
      echo "$now job $id still qw after ${mins} min with a valid request. Diagnose before waiting further:"
      qcheck="$(dirname "$0")/qcheck.py"
      if [ -x "$qcheck" ]; then
        "$qcheck" "$id" || true
      else
        qstat -j "$id" 2>/dev/null | grep -E '^(hard resource_list|parallel environment|project)'
        echo "  cluster pending jobs: $(qstat -u '*' -s p 2>/dev/null | tail -n +3 | wc -l)"
      fi
      exit 4
    fi
  fi
  sleep "$poll"
done
