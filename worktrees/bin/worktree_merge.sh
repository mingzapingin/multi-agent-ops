#!/bin/bash
# Safely merge wt/<taskId> into the main branch (--no-ff) while holding main_lock.sh, pre-checked with git_guard.sh.
# The branch is resolved to one commit first; exactly that commit is checked and merged.
#   usage: worktree_merge.sh <taskId> "<acceptance summary>" [main-branch]
set -euo pipefail
id=${1:?usage: worktree_merge.sh <taskId> "<summary>" [main-branch]}
case "$id" in ''|.*|-*|*[!a-zA-Z0-9._-]*|*..*) echo "invalid task id: $id" >&2; exit 2 ;; esac
why=${2:?give an acceptance summary}
base=${3:-$(git symbolic-ref --short HEAD 2>/dev/null || echo main)}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
GUARD="$SCRIPT_DIR/../../guards/bin/git_guard.sh"
MAIN=$(cd "$(git rev-parse --path-format=absolute --git-common-dir)/.." && pwd)
L="$MAIN/.git/main-tree.lock.d"
[ "$(cut -d' ' -f1 "$L/owner" 2>/dev/null || true)" = "$id" ] || { echo "take the lock first: main_lock.sh acquire $id" >&2; exit 1; }
cd "$MAIN"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "main tree has uncommitted tracked changes" >&2; exit 1; }
[ "$(git branch --show-current)" = "$base" ] || { echo "main tree is not on $base" >&2; exit 1; }
if [ -d ".worktrees/$id" ]; then
  [ -z "$(git -C ".worktrees/$id" status --porcelain --untracked-files=no)" ] || { echo ".worktrees/$id has uncommitted tracked changes" >&2; exit 1; }
fi
sha=$(git rev-parse --verify --quiet "refs/heads/wt/$id^{commit}") || { echo "no such branch: wt/$id" >&2; exit 1; }
"$GUARD" --branch "$sha" "$base" || exit 1

# Which shared directories exist now? Each must still be a real directory afterwards.
IFS='|' read -r -a DIRS <<< "data/derived|logs|.cache|.conda|.venv|.worktrees|${GIT_GUARD_EXTRA_DIRS:-}"
before=()
for d in "${DIRS[@]}"; do
  if [ -n "$d" ] && [ -d "$d" ] && [ ! -L "$d" ]; then before+=("$d"); fi
done
rc=0
git merge --no-ff "$sha" -m "Merge wt/$id: $why" || rc=$?
for d in ${before[@]+"${before[@]}"}; do
  if [ -L "$d" ] || [ ! -d "$d" ]; then
    echo "ALARM: $d is missing or no longer a real directory after merge; stop immediately" >&2
    exit 1
  fi
done
[ "$rc" = 0 ] || exit "$rc"
git log --oneline -1
