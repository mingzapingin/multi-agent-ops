#!/bin/bash
# Smart SGE job waiter: stops immediately on Eqw, validates plain qw at 5 min with `qalter -w v`, diagnoses qw at max_qw.
# Usage: qwait.sh JOBID [poll_seconds=60] [max_qw_minutes=20]
# Exit: 0 left queue, 2 error state (E/Eqw), 3 unrunnable request, 4 still qw at max_qw, 64 usage error.
id=${1:-}; poll=${2:-60}; maxqw=${3:-20}
case "$id" in ''|*[!0-9]*) echo "usage: qwait.sh JOBID [poll_seconds] [max_qw_minutes]"; exit 64 ;; esac
t0=$(date +%s); validated=0; held_said=0
while :; do
  st=$(qstat -u "$USER" 2>/dev/null | awk -v id="$id" '$1==id {print $5}' | sort -u | tr '\n' ' ')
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
      qstat -j "$id" 2>/dev/null | grep -E '^(hard resource_list|parallel environment|project)'
      echo "  cluster pending jobs: $(qstat -u '*' -s p 2>/dev/null | tail -n +3 | wc -l)"
      exit 4
    fi
  fi
  sleep "$poll"
done
