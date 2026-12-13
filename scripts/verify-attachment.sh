#!/usr/bin/env bash
# Release gate, step 1 (ADR-009 §10.4): prove the module actually loads.
# This is the check whose absence stranded the previous deployment.
set -euo pipefail
IMAGE="${1:?usage: verify-attachment.sh <image>}"

echo "== module file present =="
docker run --rm --entrypoint sh "$IMAGE" -c \
  'ls -l /usr/lib/nginx/modules/ngx_cp_attachment_module.so'

echo "== nginx version in image =="
docker run --rm --entrypoint nginx "$IMAGE" -v

echo "== nginx -t with the module loaded =="
# A version mismatch surfaces here as:
#   "module ... version 1030004 instead of 1030005"  or  "is not binary compatible"
if ! out=$(docker run --rm --entrypoint nginx "$IMAGE" -t 2>&1); then
  echo "$out"
  echo "FAIL: nginx refused the configuration with the attachment loaded." >&2
  exit 1
fi
echo "$out"
case "$out" in
  *"not binary compatible"*|*"instead of"*)
    echo "FAIL: attachment was built against a different nginx version." >&2; exit 1 ;;
esac
echo "PASS: attachment loads on this nginx build."
