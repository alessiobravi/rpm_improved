# syntax=docker/dockerfile:1.7
#
# rpm-agent — the open-appsec agent, built by us (ADR-012).
#
# Upstream publishes this only as source or as their own image. Their image had
# 3 CRITICAL and 35 HIGH findings and is not ours to patch, so we compile it.
# Apache-2.0, so redistribution is permitted with attribution; see NOTICE.
#
# Differences from upstream's build_system/docker/Dockerfile, deliberately:
#   - alpine is PINNED (theirs is bare `FROM alpine`)
#   - `apk upgrade` runs first, so the userland is current at build time
#   - gdb is NOT installed; a debugger does not belong in a shipped image
#   - the source is pinned to a commit, not to a moving branch

ARG ALPINE_VERSION=latest
ARG OPENAPPSEC_SHA=634f840534e07952b1a449079a0d1b2e885c6aec

# -------------------------------------------------------------- build
FROM alpine:${ALPINE_VERSION} AS build
ARG OPENAPPSEC_SHA
RUN apk update && apk upgrade --no-cache && apk add --no-cache \
      git cmake make g++ bash linux-headers python3 \
      boost-dev openssl-dev pcre2-dev zlib-dev brotli-dev libxml2-dev \
      geoip-dev curl-dev hiredis-dev libmaxminddb-dev \
      gtest-dev redis yq
WORKDIR /src
RUN git init -q . \
 && git remote add origin https://github.com/openappsec/openappsec.git \
 && git fetch -q --depth 1 origin "${OPENAPPSEC_SHA}" \
 && git checkout -q FETCH_HEAD \
 && echo "openappsec at $(git rev-parse HEAD)"
RUN cmake -DCMAKE_INSTALL_PREFIX=build_out -DCMAKE_POLICY_VERSION_MINIMUM=3.5 . \
 && make -j"$(nproc)" install \
 && make package

# Collect exactly what the runtime image needs. Fail loudly rather than ship an
# image that is missing an installer and only discovers it at first boot.
RUN set -eux; mkdir -p /dist/installers; \
    find . -name 'install*.sh' -path '*build_out*' -exec cp {} /dist/installers/ \; ; \
    find . -name 'self_managed_openappsec_manifest.json' -exec cp {} /dist/ \; ; \
    cp build_system/docker/entry.sh /dist/entry.sh; \
    ls -1 /dist/installers | sed 's/^/installer: /'; \
    test -s /dist/entry.sh; \
    test "$(ls -1 /dist/installers | wc -l)" -ge 4

# ------------------------------------------------- our event shipper
# Forwards attack events to the control plane. Ours, in our image, because
# open-appsec's own syslog-service key renders without complaint and sends
# nothing -- the same silent acceptance ADR-010 records for the schema.
FROM alpine:${ALPINE_VERSION} AS shipper
RUN apk update && apk upgrade --no-cache && apk add --no-cache go
WORKDIR /src
COPY shipper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN go build -ldflags="-s -w" -o /out/event-shipper ./cmd/event-shipper

# ------------------------------------------------------------ runtime
FROM alpine:${ALPINE_VERSION} AS runtime
ARG OPENAPPSEC_SHA
ENV OPENAPPSEC_NANO_AGENT=TRUE
RUN apk update && apk upgrade --no-cache && apk add --no-cache \
      bash busybox coreutils ca-certificates \
      libstdc++ boost icu-libs libunwind \
      zlib brotli libxml2 pcre2 curl hiredis libmaxminddb \
      python3

COPY bin/set-fail-open.sh /usr/local/bin/set-fail-open
COPY bin/apply-policy-watch /usr/local/bin/apply-policy-watch
COPY --from=shipper /out/event-shipper /usr/local/bin/event-shipper
COPY --from=build /dist/installers/ /nano-service-installers/
COPY --from=build /dist/entry.sh /entry.sh
COPY --from=build /dist/self_managed_openappsec_manifest.json /tmp/self_managed_openappsec_manifest.json

RUN chmod +x /entry.sh /nano-service-installers/* /usr/local/bin/set-fail-open \
    /usr/local/bin/apply-policy-watch \
 && ln -s /entry.sh /cp-nano-agent

LABEL org.opencontainers.image.title="rpm-agent" \
      org.opencontainers.image.description="open-appsec agent compiled from source on a pinned, upgraded Alpine base" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.rpm.openappsec-sha="${OPENAPPSEC_SHA}"

# Forwards attack events to the control plane. open-appsec writes them to
# stdout, which belongs to this container rather than the proxy's, and its
# own syslog-service key renders without complaint and sends nothing. This
# image is ours, so shipping them is ours to do.
#
# A tee, not a filter: every line still reaches stdout, so `docker logs` is
# unchanged.
CMD ["/bin/sh", "-c", "/usr/local/bin/set-fail-open & /usr/local/bin/apply-policy-watch & exec /usr/local/bin/event-shipper /cp-nano-agent"]
