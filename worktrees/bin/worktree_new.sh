#!/bin/bash
# Create an isolated git worktree at .worktrees/<taskId> on branch wt/<taskId>, sharing heavy ignored directories
# (.conda, .cache, .venv, data/derived, logs) by symlink, and writing a gitignored CLAUDE.local.md.
#   usage: worktree_new.sh <taskId> [base-branch=main]
set -euo pipefail
id=${1:?usage: worktree_new.sh <taskId> [base-branch]}
case "$id" in ''|.*|-*|*[!a-zA-Z0-9._-]*|*..*) echo "invalid task id: $id" >&2; exit 2 ;; esac
base=${2:-$(git symbolic-ref --short HEAD 2>/dev/null || echo main)}
git rev-parse --verify --quiet --end-of-options "$base^{commit}" >/dev/null || { echo "no such base: $base" >&2; exit 2; }
case "$base" in -*) echo "invalid base: $base" >&2; exit 2 ;; esac
MAIN=$(cd "$(git rev-parse --path-format=absolute --git-common-dir)/.." && pwd)
cd "$MAIN"
wt=.worktrees/$id
br=wt/$id
[ -e "$wt" ] && { echo "$wt already exists" >&2; exit 1; }
if git show-ref --verify --quiet "refs/heads/$br"; then
  git worktree add "$wt" "$br"
else
  git worktree add -b "$br" "$wt" "$base"
fi
for d in .conda .cache .venv data/derived logs; do
  [ -e "$MAIN/$d" ] || continue
  mkdir -p "$wt/$(dirname "$d")"
  ln -s "$MAIN/$d" "$wt/$d"
done
mkdir -p "$wt/taskstate/$id"
cat > "$wt/CLAUDE.local.md" <<EOF
# Worktree checkout for $id (created $(date +%F))

- You are the sole owner of **$id** on branch \`$br\`.
- Read \`taskstate/$id/STATE.md\` at start and update it (including \`owner_agent: claude|agy|codex\`) at end.
- Commit with explicit file pathspecs (\`git commit -m "..." -- <paths>\`); never bypass git hooks (\`--no-verify\`).
- Heavy directories (\`data/derived\`, \`logs\`, \`.cache\`, \`.conda\`, \`.venv\`) are symlinks to the main tree: NEVER add or commit them.
- Shared files on \`$base\` change only in the main tree while holding \`main_lock.sh\`.
EOF
echo "created $wt on $br"
