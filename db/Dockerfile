# syntax=docker/dockerfile:1.7
# rpm-db — PostgreSQL from Alpine packages on a pinned, upgraded base (ADR-012).
# No vendor database image: we patch it on our own schedule like everything else.
ARG ALPINE_VERSION=latest
FROM alpine:${ALPINE_VERSION} AS runtime
ARG PG_PKG=postgresql18

RUN apk update && apk upgrade --no-cache \
 && apk add --no-cache ${PG_PKG} ${PG_PKG}-client su-exec tzdata ca-certificates \
 && mkdir -p /var/lib/postgresql/data /run/postgresql \
 && chown -R postgres:postgres /var/lib/postgresql /run/postgresql \
 && chmod 700 /var/lib/postgresql/data

ENV PGDATA=/var/lib/postgresql/data \
    POSTGRES_USER=rpm \
    POSTGRES_DB=rpm \
    PATH="/usr/libexec/postgresql18:${PATH}"

COPY entrypoint.sh /usr/local/bin/rpm-db-entrypoint
RUN chmod +x /usr/local/bin/rpm-db-entrypoint

LABEL org.opencontainers.image.title="rpm-db" \
      org.opencontainers.image.source="https://github.com/alessiobravi/rpm_improved" \
      org.opencontainers.image.licenses="MIT"

HEALTHCHECK --interval=10s --timeout=5s --start-period=30s \
  CMD ["su-exec", "postgres", "pg_isready", "-q"]

EXPOSE 5432
ENTRYPOINT ["/usr/local/bin/rpm-db-entrypoint"]
