# syntax=docker/dockerfile:1.7
# rpm-core — control plane: API, renderer, and the web interface, in one binary.
ARG ALPINE_VERSION=latest

# ---------------------------------------------------------- interface
FROM alpine:${ALPINE_VERSION} AS ui
RUN apk update && apk upgrade --no-cache && apk add --no-cache nodejs npm
WORKDIR /ui
COPY ui/package.json ./
RUN npm install --no-audit --no-fund
COPY ui/ ./
RUN npm run check && npx tsc --noEmit && npm run build \
 && BUILDID=$(cat dist/app.js dist/index.html | sha256sum | cut -c1-12) \
 && sed -i "s|/app.js|/app.js?v=$BUILDID|" dist/index.html \
 && grep -o 'app.js?v=[a-f0-9]*' dist/index.html \
 && ls -l dist

# ------------------------------------------------------------- binary
FROM alpine:${ALPINE_VERSION} AS build
RUN apk update && apk upgrade --no-cache && apk add --no-cache go git
WORKDIR /src
COPY core/go.mod core/go.sum ./
RUN go mod download
COPY core/ ./
# The built interface is embedded, so the binary is a single artefact with no
# runtime asset directory to go missing.
COPY --from=ui /ui/dist/ ./internal/api/ui/
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
# "dev" unless the release workflow passes the tag, which is what
# main.go already intends: it declares var version = "dev" and calls
# that honest rather than claiming a release. This default overrode
# it. Every build made anywhere -- a developer's laptop, a lab, a
# branch thirteen commits past the tag -- reported itself as 0.4.1,
# and the interface's About page said so. A build that misreports its
# own version is one nobody can match to a commit when it misbehaves.
ARG RPM_VERSION=dev
RUN go build -ldflags="-s -w -X main.version=${RPM_VERSION}" -o /out/rpm-core ./cmd/rpm-core

# ------------------------------------------------------------ runtime
FROM alpine:${ALPINE_VERSION} AS runtime
# postgresql-client is for `rpm-core backup`. pg_dump rather than our own
# SQL: it is the authority on dumping Postgres and tracks the server's
# features, where a hand-rolled dump silently loses a column the first
# time a migration adds one. The client major version must be >= the
# server's, so this tracks rpm-db.
RUN apk update && apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata postgresql18-client \
 && adduser -S -D -H -u 10001 rpm \
 && pg_dump --version
COPY --from=build /out/rpm-core /usr/local/bin/rpm-core
# Scheduled backups write here. Created in the image and owned by the
# unprivileged user on purpose: Docker copies this directory's ownership
# into a fresh named volume mounted over it, which is the only way an
# unprivileged process can write to one.
RUN mkdir -p /var/lib/rpm-backups && chown 10001:10001 /var/lib/rpm-backups
RUN mkdir -p /ext/crowdsec && chown 10001:10001 /ext/crowdsec
# Where SIEM events are written for a collector agent to read. Owned by
# the unprivileged user here, because Docker seeds an empty named
# volume from the image's directory -- including its ownership. Without
# this the mount arrives root-owned and the process cannot create the
# file, which it reports but cannot fix.
RUN mkdir -p /var/log/rpm && chown 10001:10001 /var/log/rpm

USER rpm
LABEL org.opencontainers.image.title="rpm-core" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="MIT"
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/rpm-core"]
CMD ["serve"]
