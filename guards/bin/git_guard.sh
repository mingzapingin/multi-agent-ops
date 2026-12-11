#!/bin/bash
# Refuse a commit or merge that would add a symlink, anything under a shared ignored directory, or a file that would
# replace a PARENT of one (a file named `data` makes git delete the ignored directory `data/derived`).
#   git_guard.sh --staged [commit|merge]    check the index (use this in pre-commit / pre-merge-commit hooks)
#   git_guard.sh --branch <ref> [<into>]    check a branch BEFORE merging (no symlink anywhere in its tree,
#                                           and nothing it brings in since the merge base is guarded)
#   git_guard.sh commit|merge               legacy: newline-separated `git diff --raw --no-renames` lines on stdin.
#                                           Quoted or malformed lines are refused; prefer --staged.
# Add directories with GIT_GUARD_EXTRA_DIRS="dir1|path/to/dir2" (literal paths; it can only add, never remove).
# Anything this script cannot read or resolve is refused (fail closed).
set -uo pipefail

IFS='|' read -r -a DIRS <<< "data/derived|logs|.cache|.conda|.venv|.worktrees|${GIT_GUARD_EXTRA_DIRS:-}"

refuse() { echo "git_guard: $*" >&2; exit 1; }

# check_entry <new mode> <status> <path>: returns 1 if the entry must be refused.
check_entry() {
  local mode=$1 status=$2 path=$3 d
  [ "$status" = D ] && return 0
  if [ "$mode" = 120000 ]; then
    printf 'git_guard: %s would add a symlink: %q\n' "$what" "$path" >&2
    return 1
  fi
  for d in "${DIRS[@]}"; do
    d=${d#./}; d=${d%/}
    [ -n "$d" ] || continue
    if [[ "$path/" == "$d/"* ]]; then
      printf 'git_guard: %s would add a path under a shared, ignored directory: %q\n' "$what" "$path" >&2
      return 1
    fi
    if [[ "$d/" == "$path/"* ]]; then
      printf 'git_guard: %s would replace the parent of shared directory %q with a file: %q\n' "$what" "$d" "$path" >&2
      return 1
    fi
  done
  return 0
}

verdict() {
  [ "$1" = 0 ] && return 0
  cat >&2 <<'MSG'
git_guard: refused. Unstage it (git restore --staged <path>) and commit with explicit pathspecs (git commit -m ... -- <paths>).
Never bypass this with --no-verify.
MSG
  return 1
}

# Reads NUL-separated `git diff --raw -z` records (":oldmode newmode old new STATUS" NUL path NUL).
check_z() {
  local meta path bad=0 f
  while IFS= read -r -d '' meta; do
    IFS= read -r -d '' path || { echo "git_guard: truncated git diff output" >&2; bad=1; break; }
    read -r -a f <<< "$meta"
    if [ "${#f[@]}" != 5 ] || [ -z "$path" ]; then
      echo "git_guard: unexpected git diff record" >&2; bad=1; continue
    fi
    check_entry "${f[1]}" "${f[4]}" "$path" || bad=1
  done
  verdict "$bad"
}

case "${1:-}" in
  --branch)
    ref=${2:?usage: git_guard.sh --branch <ref> [<into>]}; into=${3:-HEAD}
    what="merge of $ref"
    sha=$(git rev-parse --verify --quiet --end-of-options "$ref^{commit}") || refuse "refused: no such commit: $ref"
    into_sha=$(git rev-parse --verify --quiet --end-of-options "$into^{commit}") || refuse "refused: no such commit: $into"
    links=$(git ls-tree -r "$sha" | awk '$1=="120000"{sub(/^[^\t]*\t/,""); print}') || refuse "refused: cannot list $ref"
    if [ -n "$links" ]; then
      printf 'git_guard: %s holds a symlink; merging or checking it out can delete ignored data: %s\n' "$ref" "$links" >&2
      echo "git_guard: refused. Remove the link on the branch (git rm --cached <path>) and commit, then merge." >&2
      exit 1
    fi
    git diff --raw -z --no-renames --end-of-options "$into_sha...$sha" | check_z || exit 1
    ;;
  --staged)
    what=${2:-commit}
    git diff --cached --raw -z --no-renames | check_z || exit 1
    ;;
  --*) refuse "unknown option: $1" ;;
  *)
    what=${1:-commit}
    bad=0
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      meta=${line%%$'\t'*}; path=${line#*$'\t'}
      read -r -a f <<< "$meta"
      if [ "$path" = "$line" ] || [ -z "$path" ] || [ "${#f[@]}" != 5 ] || [[ "$path" == \"* ]]; then
        echo "git_guard: cannot safely read this entry (quoted name or unexpected format); call 'git_guard.sh --staged' instead" >&2
        bad=1; continue
      fi
      check_entry "${f[1]}" "${f[4]}" "$path" || bad=1
    done
    verdict "$bad" || exit 1
    ;;
esac
exit 0
