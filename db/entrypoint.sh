#!/bin/sh
# Initialise on first boot, then run postgres in the foreground as PID 1.
set -e

: "${PGDATA:=/var/lib/postgresql/data}"
: "${POSTGRES_USER:=rpm}"
: "${POSTGRES_DB:=rpm}"

if [ -z "${POSTGRES_PASSWORD:-}" ]; then
  echo "rpm-db: POSTGRES_PASSWORD is required" >&2
  exit 2
fi

mkdir -p "$PGDATA" /run/postgresql
chown -R postgres:postgres "$PGDATA" /run/postgresql
chmod 700 "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  echo "rpm-db: initialising cluster in $PGDATA" >&2
  # Local socket trust is safe: the socket lives inside this container only.
  # Everything over TCP must authenticate with scram-sha-256.
  su-exec postgres initdb -D "$PGDATA" -U "$POSTGRES_USER" \
      --auth-local=trust --auth-host=scram-sha-256 --encoding=UTF8 >/dev/null

  printf "\nhost all all all scram-sha-256\n" >> "$PGDATA/pg_hba.conf"
  printf "\nlisten_addresses = '*'\n" >> "$PGDATA/postgresql.conf"

  # Start on the socket only while bootstrapping, so nothing can connect over
  # the network before the password is set.
  su-exec postgres pg_ctl -D "$PGDATA" -o "-c listen_addresses=''" -w start >/dev/null
  su-exec postgres psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
      -c "ALTER USER \"$POSTGRES_USER\" WITH PASSWORD '$POSTGRES_PASSWORD';" >/dev/null
  if [ "$POSTGRES_DB" != "postgres" ]; then
    su-exec postgres createdb -U "$POSTGRES_USER" "$POSTGRES_DB"
  fi
  su-exec postgres pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null
  echo "rpm-db: cluster ready" >&2
fi

exec su-exec postgres postgres -D "$PGDATA"
