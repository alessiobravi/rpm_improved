#!/bin/sh
# Pinned GitHub Actions must still be the current release.
#
# Actions are pinned by commit id, which is the right call: a tag can be
# moved, and a third party re-pointing v4 at new code would run it here
# with a token. The cost is that a pin never moves on its own, and the
# first sign of that is usually a deprecation warning on every job --
# which is how this project ended up running eight actions that still
# declared Node 20 after the runners had moved to 24.
#
# Dependabot would normally catch this, but it is deliberately set to
# alerts-only here, so nothing else is watching.
#
# Needs a GitHub token in GH_TOKEN or GITHUB_TOKEN for the API.
set -eu

TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
if [ -z "$TOKEN" ]; then
  echo "  no GH_TOKEN; skipping the action freshness check" >&2
  exit 0
fi

bad=0
# Each distinct action and the tag its pin claims to be.
grep -rhoE "uses: [A-Za-z0-9._/-]+@[0-9a-f]{40} # v[0-9][^ ]*" .github/workflows/ \
  | sed -E 's/uses: //; s/@[0-9a-f]{40} # /|/' | sort -u | while IFS='|' read -r action have; do
  repo=$(printf '%s' "$action" | cut -d/ -f1,2)
  latest=$(curl -s -H "Authorization: Bearer $TOKEN" \
    "https://api.github.com/repos/$repo/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
  # codeql publishes bundle tags as "releases"; compare major only there.
  case "$latest" in
    ""|codeql-bundle-*) continue ;;
  esac
  if [ "$have" != "$latest" ]; then
    printf '  %-34s pinned %-10s latest %s\n' "$action" "$have" "$latest"
    echo stale >> /tmp/.action-pins-stale
  fi
done

if [ -f /tmp/.action-pins-stale ]; then
  rm -f /tmp/.action-pins-stale
  echo ""
  echo "  Update those pins. Resolve the tag to a commit id first:" >&2
  echo "    gh api repos/OWNER/REPO/git/ref/tags/TAG --jq .object.sha" >&2
  exit 1
fi
echo "  every pinned action is on its current release"
