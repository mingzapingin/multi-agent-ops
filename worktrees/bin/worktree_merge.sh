#!/bin/bash
# Safely merge wt/<taskId> into the main branch (--no-ff) while holding main_lock.sh, pre-checked with git_guard.sh.
#   usage: worktree_merge.sh <taskId> "<acceptance summary>" [main-branch]
set -euo pipefail
id=${1:?usage: worktree_merge.sh <taskId> "<summary>" [main-branch]}
case "$id" in ''|.*|*[!a-zA-Z0-9._-]*|*..*) echo "invalid task id: $id" >&2; exit 2 ;; esac
why=${2:?give an acceptance summary}
base=${3:-$(git symbolic-ref --short HEAD 2>/dev/null || echo main)}
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
GUARD=${GIT_GUARD_BIN:-"$SCRIPT_DIR/../../guards/bin/git_guard.sh"}
MAIN=$(cd "$(git rev-parse --path-format=absolute --git-common-dir)/.." && pwd)
L="$MAIN/.git/main-tree.lock.d"
[ "$(cut -d' ' -f1 "$L/owner" 2>/dev/null || true)" = "$id" ] || { echo "take the lock first: main_lock.sh acquire $id" >&2; exit 1; }
cd "$MAIN"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "main tree has uncommitted tracked changes" >&2; exit 1; }
[ "$(git branch --show-current)" = "$base" ] || { echo "main tree is not on $base" >&2; exit 1; }
if [ -d ".worktrees/$id" ]; then
  [ -z "$(git -C ".worktrees/$id" status --porcelain --untracked-files=no)" ] || { echo ".worktrees/$id has uncommitted tracked changes" >&2; exit 1; }
fi
"$GUARD" --branch "wt/$id" "$base" || exit 1
git merge --no-ff "wt/$id" -m "Merge wt/$id: $why"
git log --oneline -1
for d in data/derived logs .cache .conda .venv; do
  if [ -L "$d" ] || { [ -e "$d" ] && [ ! -d "$d" ]; }; then
    echo "ALARM: $d is no longer a real directory after merge; stop immediately" >&2
    exit 1
  fi
done
