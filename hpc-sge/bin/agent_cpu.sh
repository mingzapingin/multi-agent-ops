#!/bin/bash
# Show how close the interactive AI agent process (claude, agy/antigravity, codex) running this shell is to an HPC
# login-node CPU reaper limit (defaults: warn at 10 CPU-min, stop at 15 CPU-min; override via WARN_MIN / LIMIT_MIN).
# Usage: agent_cpu.sh [pid]
# Exit: 0 ok, 1 warn (>= WARN_MIN), 2 over limit (>= LIMIT_MIN), 3 no agent process found.
warn_min=${WARN_MIN:-10}
limit_min=${LIMIT_MIN:-15}
pid=${1:-}
agent=""
if [ -z "$pid" ]; then
  p=$$
  while [ "$p" -gt 1 ]; do
    comm=$(cat "/proc/$p/comm" 2>/dev/null || true)
    argv0=$(tr '\0' '\n' < "/proc/$p/cmdline" 2>/dev/null | head -n 1 || true)
    base0=$(basename "$argv0" 2>/dev/null || true)
    case "$comm" in
      claude) pid=$p; agent=claude; break ;;
      codex)  pid=$p; agent=codex; break ;;
      agy|antigravity|antigravity-cli) pid=$p; agent=$comm; break ;;
      language_server*)
        case "$argv0" in
          *antigravity*|*.gemini*) pid=$p; agent=antigravity; break ;;
        esac ;;
    esac
    case "$base0" in
      claude) pid=$p; agent=claude; break ;;
      codex)  pid=$p; agent=codex; break ;;
      agy|antigravity|antigravity-cli) pid=$p; agent=$base0; break ;;
    esac
    p=$(awk '{print $4}' "/proc/$p/stat" 2>/dev/null) || break
  done
else
  case "$pid" in ''|*[!0-9]*) echo "invalid pid: $pid" >&2; exit 64 ;; esac
  agent=$(cat "/proc/$pid/comm" 2>/dev/null || echo agent)
fi
if [ -z "$pid" ] || [ ! -r "/proc/$pid/stat" ]; then
  echo "no agent process found in ancestor tree (claude/agy/codex; inside a PID-namespaced sandbox, pass a PID)"
  exit 3
fi
hz=$(getconf CLK_TCK); up=$(awk '{print $1}' /proc/uptime)
read -r ut st cut cst start < <(sed 's/^.*) //' "/proc/$pid/stat" | awk '{print $12, $13, $14, $15, $20}')
awk -v h="$(hostname -s)" -v ag="$agent" -v pid="$pid" -v ut="$ut" -v st="$st" -v cut="$cut" -v cst="$cst" \
    -v start="$start" -v hz="$hz" -v up="$up" -v wm="$warn_min" -v lm="$limit_min" 'BEGIN{
  own=(ut+st)/hz/60; kids=(cut+cst)/hz/60; tot=own+kids; life=(up-start/hz)/60; pct=(life>0)?100*tot/life:0;
  printf "%s %s pid %s: CPU %.1f min (own %.1f + commands %.1f) over %.0f min alive = %.0f%%; limit %d min\n", h, ag, pid, tot, own, kids, life, pct, lm;
  if (tot>=lm) {print "OVER the CPU limit: move further work to batch jobs and restart the session."; exit 2}
  if (tot>=wm) {print "WARNING: approaching CPU limit. Run only light commands here; use batch jobs for heavy work."; exit 1}
  exit 0}'
