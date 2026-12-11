#!/bin/bash
# Atomic mkdir lock for main-tree shared-file changes and merges.
#   main_lock.sh acquire <owner>   wait up to 10 min, then fail and name the holder
#   main_lock.sh release <owner>
#   main_lock.sh status
set -euo pipefail
MAIN=$(cd "$(git rev-parse --path-format=absolute --git-common-dir)/.." && pwd)
L="$MAIN/.git/main-tree.lock.d"
cmd=${1:?usage: main_lock.sh acquire|release|status [name]}
case "$cmd" in
  acquire)
    who=${2:?name}
    case "$who" in ''|.*|*[!a-zA-Z0-9._-]*|*..*) echo "invalid owner name: $who" >&2; exit 2 ;; esac
    for _ in $(seq 120); do
      if mkdir "$L" 2>/dev/null; then
        echo "$who $(date -Is)" > "$L/owner"
        echo "lock taken by $who"
        exit 0
      fi
      sleep 5
    done
    echo "main tree lock held by: $(cat "$L/owner" 2>/dev/null)" >&2
    exit 1 ;;
  release)
    who=${2:?name}
    holder=$(cut -d' ' -f1 "$L/owner" 2>/dev/null || true)
    [ "$holder" = "$who" ] || { echo "lock is held by '$holder', not '$who'" >&2; exit 1; }
    command rm -f "$L/owner"
    rmdir "$L"
    echo "lock released by $who" ;;
  status)
    if [ -d "$L" ]; then echo "held: $(cat "$L/owner")"; else echo "free"; fi ;;
  *) echo "unknown command $cmd" >&2; exit 1 ;;
esac
