# syntax=docker/dockerfile:1.7
#
# rpm-proxy — our image, built by us, redistributable from our own registry.
#
# POLICY (ADR-012): the only third-party image we start from is the OS base.
# Software comes from distribution PACKAGES, not from someone else's prepared
# application image. The one exception is the open-appsec attachment, which
# upstream publishes only as source or inside its own image -- so we compile it.
#
# Licences of what ships: nginx BSD-2-Clause, Alpine packages per-package,
# open-appsec attachment Apache-2.0, our code MIT. See NOTICE.

ARG ALPINE_VERSION=latest
# Exact package pin for reproducibility; upstream-watch bumps it (ADR-009).
ARG ATTACHMENT_SHA=4c88f6389e301fd1958b0448f0e0ce01888a20c5

# ------------------------------------------------------------ nginx base
FROM alpine:${ALPINE_VERSION} AS nginx-base
# apk upgrade first: base images lag package fixes and we ship this.
RUN apk update && apk upgrade --no-cache && apk add --no-cache \
      nginx \
      nginx-mod-stream \
      nginx-mod-http-js \
      nginx-mod-http-cache-purge \
      nginx-mod-http-headers-more \
      nginx-mod-http-geoip2 \
      nginx-mod-http-brotli \
      ca-certificates tzdata \
 && nginx -v

# --------------------------------- open-appsec attachment (no package exists)
FROM nginx-base AS attachment-build
ARG ATTACHMENT_SHA
# The attachment replays Alpine's full nginx configure line, so every module
# Alpine enables must be buildable here. Stripping module flags instead would
# risk changing NGX_MODULE_SIGNATURE (it encodes HTTP_DAV, HTTP_SSL, PCRE2,
# COMPAT and more), and a signature mismatch makes nginx refuse the module.
#   --with-http_xslt_module       -> libxslt-dev
#   --with-http_image_filter_module -> gd-dev
#   --with-http_perl_module       -> perl-dev
RUN apk add --no-cache git cmake make g++ bash linux-headers python3 \
      pcre2-dev zlib-dev openssl-dev brotli-dev libxml2-dev geoip-dev \
      libxslt-dev gd-dev perl-dev
WORKDIR /attachment
# No tags upstream -- only dated *-Dev branches and main -- so pin a SHA.
RUN git init -q . \
 && git remote add origin https://github.com/openappsec/attachment.git \
 && git fetch -q --depth 1 origin "${ATTACHMENT_SHA}" \
 && git checkout -q FETCH_HEAD \
 && echo "attachment at $(git rev-parse HEAD)"
# The attachment must be compiled against THIS nginx's flags. Alpine's package
# records --add-dynamic-module=/home/buildozer/... paths from its own build host;
# those directories do not exist here and would break the configure replay, so
# they are stripped. Everything that affects ABI compatibility is kept.
RUN nginx -V 2> /tmp/nginx.raw \
 && sed -E 's@--add-dynamic-module=[^ ]*@@g' /tmp/nginx.raw > /tmp/nginx.ver \
 && cat /tmp/nginx.ver
RUN ./attachments/nginx/ngx_module/nginx_version_configuration.sh --conf /tmp/nginx.ver build_out \
 && cmake -DCMAKE_INSTALL_PREFIX=build_out -DCMAKE_POLICY_VERSION_MINIMUM=3.5 . \
 && make -j"$(nproc)" install && make package \
 && find build_out -name '*.so' -print

# ----------------------------------------------- our reload agent (our source)
FROM alpine:${ALPINE_VERSION} AS agent-build
RUN apk update && apk upgrade --no-cache && apk add --no-cache go
WORKDIR /src
COPY agent/ ./
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
# Stamped like rpm-core's binary is. Without this every agent in the
# fleet reported "dev" whatever release it came from -- in the column
# whose whole job is to say what each frontend is running.
ARG RPM_VERSION=dev
RUN go build \
      -ldflags="-s -w -X github.com/alessiobravi/rpm_improved/proxy/agent/internal/protocol.AgentVersion=${RPM_VERSION}" \
      -o /out/reload-agent ./cmd/reload-agent

# -------------------------------------------------------------- runtime
FROM nginx-base AS runtime
ARG ATTACHMENT_SHA
RUN apk add --no-cache libstdc++ libxml2

COPY --from=agent-build /out/reload-agent /usr/local/bin/reload-agent

# The build emits six libraries, not the two upstream's image ships; the module
# has a hard DT_NEEDED on libshmem_ipc_2.so, so a partial copy fails at dlopen()
# before nginx even reaches its version check.
COPY --from=attachment-build /attachment/build_out/lib/ /tmp/attachment-lib/
RUN install -d /usr/lib/nginx/modules \
 && for f in /tmp/attachment-lib/*.so; do \
      case "$(basename "$f")" in \
        libngx_module.so) install -m0755 "$f" /usr/lib/nginx/modules/ngx_cp_attachment_module.so ;; \
        *)                install -m0755 "$f" /usr/lib/ ;; \
      esac; \
    done \
 && rm -rf /tmp/attachment-lib \
 && sed -i '1i load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;' /etc/nginx/nginx.conf \
 && mkdir -p /var/log/nginx /var/cache/nginx/rpm /var/lib/rpm/bundles /var/lib/rpm/staging \
      /var/cache/nginx/client_temp /var/cache/nginx/proxy_temp /var/cache/nginx/fastcgi_temp \
      /var/cache/nginx/uwsgi_temp /var/cache/nginx/scgi_temp \
      /usr/share/nginx/probe \
 && echo "probe-reached-origin" > /usr/share/nginx/probe/probe.txt \
 && chown -R nginx:nginx /var/cache/nginx /var/log/nginx \
 && ln -sf /dev/stdout /var/log/nginx/access.log \
 && ln -sf /dev/stderr /var/log/nginx/error.log

LABEL org.opencontainers.image.title="rpm-proxy" \
      org.opencontainers.image.description="nginx from Alpine packages with the open-appsec attachment compiled against it" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="MIT" \
      io.rpm.attachment-sha="${ATTACHMENT_SHA}"

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s \
  CMD ["nginx", "-t", "-q"]

# Our CrowdSec remediation, in njs. Ships with the image rather than in a
# bundle: it is code, and an upgrade should carry it like any other code.
COPY --chmod=0644 njs/crowdsec.js /usr/share/nginx/njs/crowdsec.js
COPY --chmod=0644 njs/counters.js /usr/share/nginx/njs/counters.js
COPY --chmod=0644 njs/blockpage.js /usr/share/nginx/njs/blockpage.js

COPY --chmod=0755 bin/attachment-watchdog /usr/local/bin/attachment-watchdog
COPY entrypoint.sh /usr/local/bin/rpm-entrypoint
RUN chmod +x /usr/local/bin/rpm-entrypoint

EXPOSE 80 443 443/udp 9443
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/local/bin/rpm-entrypoint"]
