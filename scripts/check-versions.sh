#!/bin/sh
# Every example that names a version must name the CURRENT one.
#
# An .env.example pinning a release that no longer exists is not a
# cosmetic problem: somebody clones, runs `docker compose up -d`, and
# gets a pull failure for an image that was deleted. Instructions that
# say "fetch v0.5.0/install.sh" are worse -- that is a 404, and the
# reader cannot tell whether the project or their shell is broken.
#
# Both happened here, which is why this runs in CI rather than living
# in somebody's memory of the release checklist.
#
#   scripts/check-versions.sh            compare against the newest v* tag
#   scripts/check-versions.sh 0.5.2      compare against a specific version
#
# Exits non-zero and names every file that disagrees.
set -eu

# What to compare against.
#
# Given a version, that is the answer. Given nothing, the examples
# themselves are the answer and the newest tag is only a floor -- the
# documented way to cut a release updates the examples, commits, and
# THEN tags, so there is always a window where the examples are ahead
# of any tag. Treating that as a failure made this check fail on every
# release commit, which is the one moment it most needs to be trusted.
want="${1:-}"
newest="$(git tag -l 'v*' --sort=-v:refname | head -1 | sed 's/^v//')"

if [ -z "$want" ]; then
  want="$(grep -E '^RPM_VERSION=' .env.example 2>/dev/null | head -1 | cut -d= -f2-)"
  [ -n "$want" ] || want="$newest"
  [ -n "$want" ] || { echo "  nothing names a version; nothing to check" >&2; exit 0; }

  # Behind a tag that exists is drift. Ahead of it is a release being
  # prepared, which is allowed and said out loud.
  if [ -n "$newest" ] && [ "$want" != "$newest" ]; then
    older="$(printf '%s\n%s\n' "$want" "$newest" | sort -V | head -1)"
    if [ "$older" = "$want" ]; then
      echo "  the examples name $want, which is older than the newest tag v$newest" >&2
      echo "  Update them, or pass the version you meant." >&2
      exit 1
    fi
    echo "  preparing $want (newest tag is v$newest)"
  fi
fi

bad=0
report() { printf '  %-34s expected %s, found %s\n' "$1" "$want" "$2"; bad=1; }

# 1. the two environment templates
for f in .env.example deploy/.env.example; do
  [ -f "$f" ] || continue
  got="$(grep -E '^RPM_VERSION=' "$f" | head -1 | cut -d= -f2-)"
  [ "$got" = "$want" ] || report "$f" "${got:-missing}"
done

# 2. the worked example in the compose header
if [ -f deploy/compose.yaml ]; then
  got="$(grep -oE 'RPM_VERSION=[0-9]+\.[0-9]+\.[0-9]+' deploy/compose.yaml | head -1 | cut -d= -f2-)"
  [ -z "$got" ] || [ "$got" = "$want" ] || report "deploy/compose.yaml" "$got"
fi

# 3. documentation that tells somebody to fetch a tagged file. A pin
#    naming a deleted release is a 404 in the reader's terminal.
for f in README.md docs/INSTALL.md; do
  [ -f "$f" ] || continue
  for got in $(grep -oE 'rpm_improved/v[0-9]+\.[0-9]+\.[0-9]+' "$f" | sed 's|.*/v||' | sort -u); do
    [ "$got" = "$want" ] || report "$f (tagged URL)" "$got"
  done
  for got in $(grep -oE '\-\-version [0-9]+\.[0-9]+\.[0-9]+' "$f" | awk '{print $2}' | sort -u); do
    [ "$got" = "$want" ] || report "$f (--version example)" "$got"
  done
done

if [ "$bad" -ne 0 ]; then
  echo ""
  echo "  Update those to $want, or pass the version you meant." >&2
  exit 1
fi
echo "  every version example names $want"
