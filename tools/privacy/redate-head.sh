#!/bin/sh
# rewrites the newest commit's author and committer dates to utc
# (rounded to the start of the utc day when privacy.quantize is on).
# git normally stamps your local timezone offset on every commit, which
# tells anyone reading the history roughly where you live.
# pass --reset-author to also swap in this repo's anonymous name/email.

ROOT=$(git rev-parse --show-toplevel)
. "$ROOT/tools/privacy/lib.sh"

at=$(git log -1 --format=%at)
want=$(anon_date_for "$at")
cur_a=$(git log -1 --format=%ad --date=raw)
cur_c=$(git log -1 --format=%cd --date=raw)

extra=""
if [ "$1" = "--reset-author" ]; then extra="--reset-author"; fi

if [ "$cur_a" = "$want" ] && [ "$cur_c" = "$want" ] && [ -z "$extra" ]; then
  exit 0
fi

PRIVACY_AMENDING=1 GIT_COMMITTER_DATE="$want" \
  git commit --amend --no-edit --no-verify --allow-empty --quiet $extra --date="$want"
