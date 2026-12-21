# shared bits for the privacy hooks and scripts.
# plain posix sh so it runs in git bash on windows as well as mac/linux.
# the patterns in here are generic on purpose: anything specific to a real
# person lives in .git/privacy/denylist.txt, which is never committed.

PRIV_GIT_DIR=$(git rev-parse --git-dir)
PRIV_DIR="$PRIV_GIT_DIR/privacy"
DENY_RAW="$PRIV_DIR/denylist.txt"
DENY=""

priv_fail() {
  printf '\n  [privacy] %s\n' "$1" >&2
}

priv_note() {
  printf '  [privacy] %s\n' "$1" >&2
}

# local-only files that must never be committed, whatever .gitignore says
LOCAL_ONLY_RE='(^|/)(CLAUDE\.local\.md|LOCAL_NOTES\.md|\.env(\..*)?|.*\.pem|id_(rsa|ed25519)(\.pub)?|steam_appid\.txt)$'

# absolute paths from someone's own computer (these carry account names)
PATH_RE='([A-Za-z]:[\\/]+(Users|Documents and Settings)[\\/]+[^\\/ ]+)|(/Users/[^/ ]+/)|(/home/[^/ ]+/)'
# timezone names and offsets written as text
TZ_RE='((Africa|America|Antarctica|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Z][A-Za-z_]+)|((UTC|GMT)[ ]?[+-][0-9]{1,2}([^0-9]|$))'
EMAIL_RE='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
SESSION_RE='claude\.ai/(code/)?session|claude-session:'

# files where the generic patterns are expected (the checker itself, third-party addons)
generic_exempt() {
  case "$1" in
    .githooks/*|tools/privacy/*|game/addons/*) return 0 ;;
  esac
  return 1
}

# binary-ish files: their content isn't in the text diff (and lfs files only
# show a pointer), so they get scanned straight from the working folder
is_binary_path() {
  case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
    *.png|*.jpg|*.jpeg|*.webp|*.gif|*.tga|*.bmp|*.tif|*.tiff|*.exr|*.hdr|*.psd|*.kra|*.aseprite|*.ase) return 0 ;;
    *.wav|*.ogg|*.mp3|*.flac|*.opus) return 0 ;;
    *.blend|*.blend1|*.glb|*.gltf|*.fbx|*.obj|*.res|*.scn) return 0 ;;
    *.mp4|*.webm|*.mov|*.mkv|*.pdf|*.ttf|*.otf|*.zip|*.7z|*.exe|*.dll|*.so|*.dylib|*.pck) return 0 ;;
  esac
  return 1
}

is_media_path() {
  case "$(printf '%s' "$1" | tr 'A-Z' 'a-z')" in
    *.png|*.jpg|*.jpeg|*.webp|*.gif|*.tif|*.tiff|*.psd|*.wav|*.ogg|*.mp3|*.flac|*.opus|*.mp4|*.webm|*.mov|*.mkv|*.pdf) return 0 ;;
  esac
  return 1
}

# loads the denylist into a temp file without comments, blanks or windows line endings
load_denylist() {
  if [ ! -f "$DENY_RAW" ]; then
    priv_fail "no denylist found at $DENY_RAW. run: sh tools/privacy/setup.sh"
    return 1
  fi
  DENY=$(mktemp)
  tr -d '\r' < "$DENY_RAW" | grep -v '^[[:space:]]*#' | sed 's/[[:space:]]*$//' | grep -v '^$' > "$DENY" || true
  if [ ! -s "$DENY" ]; then
    priv_fail "your denylist is empty. add your real name, usernames, school, city etc to $DENY_RAW (see docs/PRIVACY.md)"
    return 1
  fi
  return 0
}

# allowed emails: the anonymous commit email plus anything in privacy.allowemails
allowed_emails_file() {
  _ae_f=$(mktemp)
  git config --get privacy.email > "$_ae_f" 2>/dev/null || true
  for e in $(git config --get privacy.allowemails 2>/dev/null); do printf '%s\n' "$e" >> "$_ae_f"; done
  printf '%s\n' "$_ae_f"
}

# scan a text file. $1 = label for messages, $2 = file, $3 = "generic" to also run the generic checks
scan_text() {
  _st_label=$1; _st_file=$2; _st_mode=$3; _st_bad=0
  _st_hits=$(grep -a -n -i -w -F -f "$DENY" "$_st_file" 2>/dev/null | cut -c1-160)
  if [ -n "$_st_hits" ]; then
    priv_fail "$_st_label contains something from your denylist:"
    printf '%s\n' "$_st_hits" | sed 's/^/      /' >&2
    _st_bad=1
  fi
  if [ "$_st_mode" = generic ]; then
    _st_clean=$(mktemp)
    grep -a -v "privacy-ok" "$_st_file" > "$_st_clean" 2>/dev/null || true
    _st_hits=$(grep -a -n -E "$PATH_RE" "$_st_clean" | cut -c1-160)
    if [ -n "$_st_hits" ]; then
      priv_fail "$_st_label has an absolute path from a personal computer (these include account names):"
      printf '%s\n' "$_st_hits" | sed 's/^/      /' >&2
      _st_bad=1
    fi
    _st_hits=$(grep -a -n -E "$TZ_RE" "$_st_clean" | cut -c1-160)
    if [ -n "$_st_hits" ]; then
      priv_fail "$_st_label mentions a timezone (use utc, or add 'privacy-ok' to the line if it's harmless):"
      printf '%s\n' "$_st_hits" | sed 's/^/      /' >&2
      _st_bad=1
    fi
    _st_allow=$(allowed_emails_file)
    _st_hits=$(grep -a -o -E "$EMAIL_RE" "$_st_clean" | grep -v -i -E '@(example\.(com|org|net)|users\.noreply\.github\.com)$' | grep -v -x -i -F -f "$_st_allow" | sort -u)
    # a noreply address that isn't ours is still someone's account
    _st_other=$(grep -a -o -E "$EMAIL_RE" "$_st_clean" | grep -i '@users\.noreply\.github\.com$' | grep -v -x -i -F -f "$_st_allow" | sort -u)
    _st_hits="$_st_hits$_st_other"
    if [ -n "$_st_hits" ]; then
      priv_fail "$_st_label has an email address that isn't on the allow list:"
      printf '%s\n' "$_st_hits" | sed 's/^/      /' >&2
      _st_bad=1
    fi
    rm -f "$_st_clean" "$_st_allow"
  fi
  return $_st_bad
}

# scan a binary file in the working folder
scan_binary() {
  _sb_f=$1; _sb_bad=0
  [ -f "$_sb_f" ] || return 0
  if grep -a -q -i -w -F -f "$DENY" "$_sb_f" 2>/dev/null; then
    priv_fail "$_sb_f contains something from your denylist inside the file (metadata, embedded paths...)"
    _sb_bad=1
  fi
  if grep -a -q -E "$PATH_RE" "$_sb_f" 2>/dev/null; then
    priv_fail "$_sb_f contains an absolute path from a personal computer (for .blend: File > External Data > Make Paths Relative)"
    _sb_bad=1
  fi
  if is_media_path "$_sb_f"; then
    if command -v exiftool >/dev/null 2>&1; then
      _sb_meta=$(exiftool -q -q -s -s -s -Artist -Author -Creator -By-line -OwnerName -XPAuthor -LastModifiedBy -Copyright -Rights -GPSLatitude -GPSLongitude -GPSPosition -HostComputer -UserComment "$_sb_f" 2>/dev/null)
      if [ -n "$_sb_meta" ]; then
        priv_fail "$_sb_f has identifying metadata (author/owner/gps/computer). strip it: sh tools/privacy/strip-metadata.sh \"$_sb_f\""
        _sb_bad=1
      fi
    else
      priv_note "exiftool isn't installed, so $_sb_f's metadata wasn't checked (see docs/PRIVACY.md)"
    fi
  fi
  return $_sb_bad
}

# the anonymous identity this clone must use
check_identity() {
  _ci_n=$(git config --get privacy.name)
  _ci_e=$(git config --get privacy.email)
  if [ -z "$_ci_n" ] || [ -z "$_ci_e" ]; then
    priv_fail "this clone isn't set up yet. run: sh tools/privacy/setup.sh \"<studio name>\" \"<id+name@users.noreply.github.com>\""
    return 1
  fi
  _ci_want="$_ci_n <$_ci_e>"
  for _ci_who in GIT_AUTHOR_IDENT GIT_COMMITTER_IDENT; do
    _ci_got=$(git var "$_ci_who" 2>/dev/null | sed 's/ [0-9]* [+-][0-9]*$//')
    if [ "$_ci_got" != "$_ci_want" ]; then
      priv_fail "$_ci_who is '$_ci_got' but this repo must use '$_ci_want'"
      return 1
    fi
  done
  return 0
}

# the date every commit and tag should carry: utc, and rounded down to the
# start of the utc day when privacy.quantize is on (hides what hours you work)
anon_date_for() {
  _ad_ts=$1
  _ad_q=$(git config --get privacy.quantize || echo true)
  if [ "$_ad_q" = true ]; then _ad_ts=$(( _ad_ts / 86400 * 86400 )); fi
  printf '%s +0000\n' "$_ad_ts"
}
