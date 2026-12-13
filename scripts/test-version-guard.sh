#!/usr/bin/env bash
# Negative test for ADR-007: a module built for nginx 1.30.4 must be REFUSED by
# any other nginx patch release. If this passes silently, the release gate is useless.
set -euo pipefail
WORK=/tmp/mm
rm -rf "$WORK"; mkdir -p "$WORK"

docker create --name tmpsrc rpm-proxy:dev >/dev/null
docker cp tmpsrc:/usr/lib/nginx/modules/ngx_cp_attachment_module.so "$WORK/mod.so"
for L in libnano_attachment.so libnano_attachment_util.so libosrc_compression_utils.so \
         libosrc_nginx_attachment_util.so libosrc_shmem_ipc.so libshmem_ipc_2.so; do
  docker cp "tmpsrc:/usr/lib/$L" "$WORK/$L"
done
docker rm tmpsrc >/dev/null
echo "staged libraries: $(find "$WORK" -type f | wc -l) files"
echo

for V in 1.30.3 1.29.6; do
  echo "=== module built for 1.30.4, loaded on nginx $V ==="
  if ! docker pull -q "nginx:${V}-alpine" >/dev/null 2>&1; then
    echo "  tag not available, skipping"; echo; continue
  fi
  cat > "$WORK/Dockerfile" <<EOF
FROM nginx:${V}-alpine
RUN apk add --no-cache libstdc++ brotli-libs
COPY *.so /usr/lib/
RUN mv /usr/lib/mod.so /usr/lib/nginx/modules/ngx_cp_attachment_module.so
RUN sed -i '1i load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;' /etc/nginx/nginx.conf
EOF
  docker build -q -t "rpm-mismatch:$V" "$WORK" >/dev/null
  docker run --rm --entrypoint nginx "rpm-mismatch:$V" -v 2>&1 | sed 's/^/  /'
  set +e
  OUT=$(docker run --rm --entrypoint nginx "rpm-mismatch:$V" -t 2>&1)
  RC=$?
  set -e
  echo "$OUT" | grep -v '^20[0-9][0-9]/' | sed 's/^/  /'
  if [ $RC -ne 0 ] && echo "$OUT" | grep -qE 'instead of|not binary compatible'; then
    echo "  >> CORRECT: nginx refused the module (version guard fired)"
  elif [ $RC -ne 0 ]; then
    echo "  >> refused, but for a different reason -- inconclusive"
  else
    echo "  >> !! ACCEPTED -- the version guard did NOT fire"
  fi
  docker rmi -f "rpm-mismatch:$V" >/dev/null 2>&1 || true
  echo
done
rm -rf "$WORK"
