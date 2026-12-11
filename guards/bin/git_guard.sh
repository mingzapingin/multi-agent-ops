#!/bin/bash
# Refuse a commit or merge that would add a symlink or anything under shared ignored directories.
#   git_guard.sh commit|merge               read `git diff --raw --no-renames` lines on stdin (git hooks)
#   git_guard.sh --branch <ref> [<into>]    check a branch BEFORE merging (no symlink anywhere in its tree,
#                                           and nothing it brings in since the merge base is guarded)
# Customize GUARDED_DIRS below (pipe-separated glob prefixes) or override via GIT_GUARD_EXTRA_DIRS.
if [ "${1:-}" = --branch ]; then
  ref=${2:?usage: git_guard.sh --branch <ref> [<into>]}; into=${3:-HEAD}
  links=$(git ls-tree -r "$ref" | awk '$1=="120000"{sub(/^[^\t]*\t/,""); print}')
  if [ -n "$links" ]; then
    printf 'git_guard: %s holds a symlink; merging or checking it out can delete ignored data: %s\n' "$ref" "$links" >&2
    echo "git_guard: refused. Remove the link on the branch (git rm --cached <path>) and commit, then merge." >&2
    exit 1
  fi
  git -c core.quotePath=false diff --raw --no-renames "$into...$ref" | "$0" "merge of $ref"
  exit $?
fi
what=${1:-commit}
bad=0
set -f
while IFS=$'\t' read -r meta path; do
  [ -n "$path" ] || continue
  set -- $meta
  newmode=$2; status=$5
  [ "$status" = D ] && continue
  if [ "$newmode" = 120000 ]; then
    echo "git_guard: $what would add a symlink: $path" >&2; bad=1; continue
  fi
  case "$path" in
    data/derived|data/derived/*|logs|logs/*|.cache|.cache/*|.conda|.conda/*|.venv|.venv/*|.worktrees|.worktrees/*)
      echo "git_guard: $what would add a path under a shared, ignored directory: $path" >&2; bad=1 ;;
  esac
done
if [ "$bad" = 1 ]; then
  cat >&2 <<'MSG'
git_guard: refused. Unstage it (git restore --staged <path>) and commit with explicit pathspecs (git commit -m ... -- <paths>).
Never bypass this with --no-verify.
MSG
  exit 1
fi
exit 0
