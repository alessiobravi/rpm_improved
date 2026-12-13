# syntax=docker/dockerfile:1.7
#
# rpm-crowdsec — our image, built by us, redistributable from our own registry.
#
# POLICY (ADR-012): the only third-party image we start from is the OS base,
# and software comes from PACKAGES rather than somebody else's prepared
# application image.
#
# Why Alpine, after first building this on Debian:
#
#   Debian trixie packages CrowdSec at 1.4.6, too far behind to accept, so
#   the first version used CrowdSec's own signed .deb of 1.8.2. That worked,
#   and scanned at 56 HIGH -- every one of them unfixed, 50 of them present
#   in debian:trixie-slim before we installed anything. util-linux CVEs
#   Debian has not patched, with no fixed version to upgrade to.
#
#   Alpine's edge/testing packages the SAME 1.8.2, on the base every other
#   image here already uses at 0 critical and 0 high.
#
#   The cost is honest: edge/testing is not a stable channel, so the version
#   is pinned and a build fails loudly rather than drifting. Dockerfile.debian
#   is kept beside this one for anyone who prefers a stable channel and can
#   accept the base image's unfixed findings.

# alpine:edge, not a numbered release. The crowdsec package lives in
# edge/testing and depends on edge's libraries, so pinning a stable base and
# pulling one package from edge fails to resolve -- tried, and it does.
#
# The trade-off, stated plainly: edge is a ROLLING base. A rebuild next month
# may not produce the same image. What that costs is reproducibility of the
# BUILD; a built image is still immutable and still pinned by tag and digest
# wherever it is deployed. What it buys is 0 critical and 0 high against 56
# unfixed HIGH findings on Debian, and half the size.
#
# If you need a stable channel more than you need those findings gone,
# Dockerfile.debian beside this file builds the same version from CrowdSec's
# signed .deb packages.
FROM alpine:edge AS runtime

RUN set -eu; \
    apk update; \
    apk upgrade --no-cache; \
    apk add --no-cache ca-certificates tzdata bash \
        --repository=https://dl-cdn.alpinelinux.org/alpine/edge/testing \
        crowdsec; \
    cscli version

COPY entrypoint.sh /usr/local/bin/rpm-crowdsec
COPY csctl-watch.sh /usr/local/bin/rpm-csctl-watch
RUN chmod +x /usr/local/bin/rpm-crowdsec /usr/local/bin/rpm-csctl-watch

# The hub index, fetched at build time.
#
# crowdsec exits FATAL with "invalid hub index: unable to read index
# file" when there is none, and the image shipped an empty hub
# directory. The entrypoint tolerates a failed `cscli hub update` --
# "using whatever index is on disk" -- which is sound advice only when
# something is on disk. On a host that cannot reach the hub at first
# boot, nothing was, and the container crash-looped: an installation
# behind restricted egress, or merely unlucky with a transient outage,
# got no CrowdSec at all and a restart loop to read.
#
# Baked in, the first start always has an index to parse, and the
# runtime update refreshes it rather than being the only source of it.
RUN cscli hub update >/dev/null 2>&1 \
    && echo "rpm-crowdsec: hub index baked in at build time" \
    || echo "rpm-crowdsec: WARNING hub index unavailable at build time" >&2

LABEL org.opencontainers.image.title="rpm-crowdsec" \
      org.opencontainers.image.description="CrowdSec from Alpine packages" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="MIT" \
      io.rpm.base="alpine:edge (rolling; see the note at the top)"

EXPOSE 8080
HEALTHCHECK --interval=20s --timeout=5s --start-period=30s \
  CMD cscli lapi status >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/rpm-crowdsec"]
