#!/bin/sh
# one-time privacy setup for each clone of this repo (run it on every computer you clone to).
# usage: sh tools/privacy/setup.sh "<studio name>" "<id+name@users.noreply.github.com>" ["<public contact email>"]
# the optional third argument is an email that may appear in repo files (store/press contact).
# everything it sets lives in this clone's .git folder, which is never pushed.

set -e
ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"

name=$1
email=$2
contact=$3
if [ -z "$name" ] || [ -z "$email" ]; then
  echo "usage: sh tools/privacy/setup.sh \"<studio name>\" \"<id+name@users.noreply.github.com>\"" >&2
  echo "the email is the 'noreply' one from your anonymous github account: Settings > Emails." >&2
  exit 1
fi
case "$email" in
  *@users.noreply.github.com) ;;
  *) echo "warning: '$email' isn't a github noreply address. that's fine only if it's an address made just for this studio." >&2 ;;
esac

git config user.name "$name"
git config user.email "$email"
git config user.useConfigOnly true          # never fall back to user@computer-name
git config privacy.name "$name"
git config privacy.email "$email"
[ -z "$contact" ] || git config privacy.allowemails "$contact"
[ -n "$(git config --get privacy.quantize || true)" ] || git config privacy.quantize true
git config core.hooksPath .githooks
git config commit.gpgsign false             # a personal signing key would link commits to you
git config tag.gpgsign false
git config merge.ff only                    # no merge commits: they skip the date fix (rebase instead)
git config pull.rebase true
git config push.autoSetupRemote true
git config push.followTags false            # tags only go up when you push them on purpose

GD=$(git rev-parse --git-dir)
mkdir -p "$GD/privacy"
if [ ! -f "$GD/privacy/denylist.txt" ]; then
  cat > "$GD/privacy/denylist.txt" <<'EOF'
# words that must never appear in anything committed, pushed or shipped.
# one per line. matched as whole words, ignoring upper/lower case.
# this file lives inside .git, so it is never committed.
#
# add (every spelling you use):
#   - real first name, last name, full name, nicknames, initials if unusual
#   - personal email addresses, and the part before the @
#   - your computer username (the folder name under your user folder)
#   - your computer's name
#   - personal handles: github, steam, discord, reddit, instagram, tiktok, youtube, x/bluesky
#   - names of your other public projects/repos
#   - school, course or employer names
#   - city, country, neighbourhood, timezone name and abbreviation
#   - phone number, street name, postcode
#   - names of friends who playtest, if they want to stay private too
EOF
fi

chmod +x .githooks/* tools/privacy/*.sh 2>/dev/null || true

echo
echo "done. this clone now commits as: $name <$email>"
echo "dates will be utc$( [ "$(git config privacy.quantize)" = true ] && echo ", rounded to the day" )."
echo
echo "next:"
echo "  1. fill in your denylist: $GD/privacy/denylist.txt"
echo "  2. check the remote points at your anonymous account:"
git remote -v | sed 's/^/       /'
if [ -n "$(git config --global --get user.signingkey || true)" ]; then
  echo "  note: you have a global signing key. it's switched off for this repo; keep it that way."
fi
