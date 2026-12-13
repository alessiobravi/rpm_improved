#!/usr/bin/env bash
# Nothing should be pinned to a version unless it has to be.
#
# The standard for this project is to build against what upstream
# ships today and find out immediately when that breaks, rather than
# sit on a version that was current once. A pin postpones the
# breakage and keeps the fix -- which is usually a security fix --
# out of the image in the meantime.
#
# Three pins are allowed, because each names a CHOICE rather than a
# version to sit on:
#
#   PG_PKG / postgresql NN   the major version of the database. Majors
#                            are not interchangeable: moving needs a
#                            dump and restore, so it is a decision,
#                            not a bump.
#   RPM_VERSION              this product's own version, stamped into
#                            the binary. Not an upstream package.
#   *_SHA                    third-party source built in this image.
#                            A commit id is the only thing that makes
#                            that build verifiable; following a branch
#                            would mean compiling whatever appeared
#                            there today.
#
# Anything else that pins a version fails this check. It also prints
# what the images actually resolved to, so a build records it.
set -uo pipefail

fail=0

echo "pins that are not allowed:"
hits=$(grep -nE '(^|[^A-Za-z_])(apk add|ARG [A-Z_]*(PKG|VERSION))[^#]*=[0-9]+\.[0-9]+' \
        core/Dockerfile proxy/Dockerfile appsec/Dockerfile db/Dockerfile crowdsec/Dockerfile \
        2>/dev/null | grep -vE 'PG_PKG|postgresql[0-9]+|_SHA|RPM_VERSION')
if [ -n "$hits" ]; then
  echo "$hits" | sed 's/^/  /'
  echo "$hits" | while IFS=: read -r f l _; do
    echo "::error file=${f},line=${l}::pinned to a version; this project builds against what upstream ships"
  done
  fail=1
else
  echo "  none"
fi

echo "what the images resolve to today:"
ALPINE=$(grep -m1 -oE 'ARG ALPINE_VERSION=[A-Za-z0-9.]+' proxy/Dockerfile | cut -d= -f2)
docker run --rm "alpine:${ALPINE}" sh -c \
  'apk update >/dev/null 2>&1
   . /etc/os-release 2>/dev/null
   printf "  %-14s %s\n" alpine "${PRETTY_NAME:-?}"
   for p in nginx postgresql18 go nodejs npm; do
     v=$(apk policy "$p" 2>/dev/null | sed -n 2p | tr -d " :")
     [ -n "$v" ] && printf "  %-14s %s\n" "$p" "$v"
   done'

exit $fail
