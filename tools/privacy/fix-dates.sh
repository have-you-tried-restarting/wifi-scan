#!/bin/sh
# repairs commits that haven't been pushed yet: utc dates (day-rounded if
# privacy.quantize is on) and this repo's anonymous name/email.
# it only rewrites commits that no remote has, so pushed history is never touched.
# runs by itself after every rebase (see .githooks/post-rewrite); you can also run it by hand.
#
# it rebuilds each commit with the same files and message using git's low-level
# commit-tree, so it never touches your working folder and works mid-hook.

set -e
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
. "$ROOT/tools/privacy/lib.sh"

quiet=""
[ "$1" = "--from-hook" ] && quiet=1

n=$(git config --get privacy.name)
e=$(git config --get privacy.email)
if [ -z "$n" ] || [ -z "$e" ]; then
  echo "this clone isn't set up. run: sh tools/privacy/setup.sh" >&2
  exit 1
fi

branch_ref=$(git symbolic-ref -q HEAD) || { [ -n "$quiet" ] && exit 0; echo "you're not on a branch (detached HEAD). check out your branch first." >&2; exit 1; }
[ -n "$quiet" ] || git fetch --quiet --all 2>/dev/null || echo "(couldn't reach the remote, using what this clone last saw)" >&2

old_head=$(git rev-parse HEAD)
list=$(git rev-list --reverse --topo-order HEAD --not --remotes)
if [ -z "$list" ]; then
  [ -n "$quiet" ] || echo "nothing to fix: every commit on this branch is already on the remote."
  exit 0
fi

map=$(mktemp)
lookup() { awk -v k="$1" '$1==k {print $2}' "$map"; }
changed=0
for c in $list; do
  tree=$(git rev-parse "$c^{tree}")
  pargs=""
  for p in $(git log -1 --format=%P "$c"); do
    np=$(lookup "$p"); [ -n "$np" ] || np=$p
    pargs="$pargs -p $np"
  done
  d=$(anon_date_for "$(git log -1 --format=%at "$c")")
  msgf=$(mktemp)
  git cat-file commit "$c" | sed '1,/^$/d' > "$msgf"
  # shellcheck disable=SC2086
  new=$(GIT_AUTHOR_NAME="$n" GIT_AUTHOR_EMAIL="$e" GIT_AUTHOR_DATE="$d" \
        GIT_COMMITTER_NAME="$n" GIT_COMMITTER_EMAIL="$e" GIT_COMMITTER_DATE="$d" \
        git commit-tree "$tree" $pargs -F "$msgf")
  rm -f "$msgf"
  [ "$new" = "$c" ] || changed=$((changed + 1))
  printf '%s %s\n' "$c" "$new" >> "$map"
done

new_head=$(lookup "$old_head")
rm -f "$map"
if [ "$changed" -eq 0 ]; then
  [ -n "$quiet" ] || echo "nothing to fix: unpushed commits already look right."
  exit 0
fi
git update-ref -m "privacy: utc dates and anonymous name" "$branch_ref" "$new_head" "$old_head"
echo "privacy: fixed dates/name on $changed unpushed commit(s)"
[ -n "$quiet" ] || echo "check with: git log --format='%h %an <%ae> %ad' --date=raw -5"
