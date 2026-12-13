#!/bin/bash
# RPM Improved monitoring collector for the Zabbix agent.
#
# Reads the RPM Improved PostgreSQL database through a read-only role
# and prints one value per invocation, in the form the Zabbix agent
# expects. Invoked by UserParameters -- see agent/rpm-improved.conf.
#
#   zbx-rpm.sh discovery          -> LLD JSON of enabled sites
#   zbx-rpm.sh cert_days   <id>   -> days until that site's certificate expires
#   zbx-rpm.sh backend_up  <id>   -> 1 if its backend answered, 0 if not
#   zbx-rpm.sh backend_ms  <id>   -> last backend response time, ms
#   zbx-rpm.sh attacks_min <id>   -> attacks recorded against it in the last minute
#   zbx-rpm.sh dns_ok      <id>   -> 1 if its name resolves to this fleet
#   zbx-rpm.sh probe              -> 1 if the database answered
#   zbx-rpm.sh nodes_down         -> enabled proxies not seen in 3 minutes
#   zbx-rpm.sh nodes_total        -> enabled proxies
#   zbx-rpm.sh waf_not_enforcing  -> proxies whose last deploy is not enforcing
#   zbx-rpm.sh pending_changes    -> staged revisions waiting to be applied
#   zbx-rpm.sh failed_applies     -> revisions that failed, last 24h
#   zbx-rpm.sh trial_armed        -> 1 if an apply trial is waiting to roll back
#   zbx-rpm.sh backup_age         -> seconds since the last GOOD backup
#   zbx-rpm.sh backup_result      -> 1 if the latest backup attempt succeeded
#   zbx-rpm.sh certs_expiring     -> certificates inside 14 days
#   zbx-rpm.sh certs_failing      -> certificates whose last renewal errored
#   zbx-rpm.sh logins_failed      -> failed sign-ins in the last 15 minutes
#   zbx-rpm.sh attacks_blocked    -> attacks refused in the last hour
#   zbx-rpm.sh attacks_detected   -> attacks recorded but allowed, last hour
#   zbx-rpm.sh unblock_open       -> unblock requests waiting for a person
#   zbx-rpm.sh geoip_age          -> days since the GeoIP database was built
#
# A value that cannot be read -- a table missing, a column not
# granted, a query that failed -- is reported as -1, never as 0:
# "could not tell" must not look like "nothing wrong". The template
# alarms on -1.
#
# Every value is a number. The script never returns an empty string,
# so "no data" is distinguishable from "bad data" and the probe item
# can alarm on the collector itself.

set -uo pipefail

# --- configuration -----------------------------------------------------------
# Override in /etc/default/zbx-rpm if your deployment differs.
RPM_CONTAINER="${RPM_CONTAINER:-rpm-db}"
RPM_DB="${RPM_DB:-rpm}"
RPM_USER="${RPM_USER:-zbx_monitor}"
RPM_TIMEOUT="${RPM_TIMEOUT:-10}"
[ -r /etc/default/zbx-rpm ] && . /etc/default/zbx-rpm

# Returned when an age is unknown or the thing never happened.
# Deliberately enormous (~31 years) so staleness triggers fire rather
# than stay silent: an unknown backup age is a problem, not an
# absence of one.
NEVER=999999999

psql_q() {
  timeout "$RPM_TIMEOUT" docker exec -i "$RPM_CONTAINER" \
    psql -U "$RPM_USER" -d "$RPM_DB" -At -c "$1" 2>/dev/null
}

# A count, or -1 when it could not be read. psql's exit status says
# whether the query worked; an empty or non-numeric answer counts as
# not read.
count_q() {
  local out
  if out=$(psql_q "$1") && [[ "$out" =~ ^-?[0-9]+$ ]]; then
    echo "$out"
  else
    echo -1
  fi
}

# Site ids come from Zabbix's own discovery, but an item key can be
# edited by hand. Anything not a plain integer is refused rather than
# interpolated.
valid_id() { [[ "${1:-}" =~ ^[0-9]{1,18}$ ]]; }

need_id() {
  if ! valid_id "${1:-}"; then
    echo -1
    exit 0
  fi
}

case "${1:-}" in

  discovery)
    # Enabled sites only. A disabled one is not supposed to be served,
    # so discovering it would create items that are permanently stale
    # and alarm about a site nobody is running.
    rows=$(psql_q "SELECT id::text || '|' || coalesce(domains[1],'(default site)')
                     FROM proxy_host
                    WHERE enabled
                    ORDER BY id")
    printf '{"data":['
    first=1
    while IFS='|' read -r id name; do
      [ -z "${id:-}" ] && continue
      # Escaped for JSON: a domain is operator-supplied text.
      esc=${name//\\/\\\\}; esc=${esc//\"/\\\"}
      [ $first -eq 0 ] && printf ','
      printf '{"{#SITEID}":"%s","{#SITE}":"%s"}' "$id" "$esc"
      first=0
    done <<< "$rows"
    printf ']}\n'
    ;;

  cert_days)
    need_id "${2:-}"
    # A site with no certificate is not failing, it is plain HTTP, so
    # it reports the sentinel rather than 0 days -- which would read as
    # "expires today" and page somebody at night.
    out=$(psql_q "SELECT coalesce(
                    (SELECT floor(extract(epoch FROM (c.expires_on - now())) / 86400)::bigint
                       FROM proxy_host h JOIN certificate c ON c.id = h.certificate_id
                      WHERE h.id = $2), $NEVER)")
    [[ "$out" =~ ^-?[0-9]+$ ]] && echo "$out" || echo -1
    ;;

  backend_up)
    need_id "${2:-}"
    count_q "SELECT coalesce((SELECT backend_ok::int FROM host_health
                               WHERE proxy_host_id = $2), -1)"
    ;;

  backend_ms)
    need_id "${2:-}"
    count_q "SELECT coalesce((SELECT backend_ms FROM host_health
                               WHERE proxy_host_id = $2), -1)"
    ;;

  attacks_min)
    need_id "${2:-}"
    count_q "SELECT count(*) FROM waf_event
              WHERE proxy_host_id = $2 AND NOT internal
                AND at > now() - interval '1 minute'"
    ;;

  dns_ok)
    need_id "${2:-}"
    count_q "SELECT coalesce((SELECT (dns_state = 'ok')::int FROM host_health
                               WHERE proxy_host_id = $2), -1)"
    ;;

  probe)
    out=$(psql_q "SELECT 1")
    [ "$out" = "1" ] && echo 1 || echo 0
    ;;

  nodes_down)
    # Three minutes: the agent reports far more often than that, so
    # this is a proxy that has actually stopped rather than one that
    # missed a beat.
    count_q "SELECT count(*) FROM node
              WHERE enabled
                AND (last_seen_at IS NULL OR last_seen_at < now() - interval '3 minutes')"
    ;;

  nodes_total)
    count_q "SELECT count(*) FROM node WHERE enabled"
    ;;

  waf_not_enforcing)
    # The gap ADR-011 describes: a reload can leave the attachment
    # detached, and a proxy that is up but not enforcing looks healthy
    # from everywhere except here.
    count_q "SELECT count(*) FROM node n
              WHERE n.enabled AND EXISTS (
                SELECT 1 FROM node_deployment d
                 WHERE d.node_id = n.id
                   AND d.id = (SELECT max(id) FROM node_deployment WHERE node_id = n.id)
                   AND NOT d.enforcing)"
    ;;

  pending_changes)
    count_q "SELECT count(*) FROM config_revision WHERE state = 'staged'"
    ;;

  failed_applies)
    count_q "SELECT count(*) FROM config_revision
              WHERE state = 'failed' AND created_at > now() - interval '24 hours'"
    ;;

  trial_armed)
    # A trial that is still armed means a rollback is pending. Worth
    # seeing: if the panel dies holding one, the fleet reverts and
    # nobody told the monitoring.
    count_q "SELECT count(*) FROM apply_trial WHERE expires_at > now()"
    ;;

  backup_age)
    out=$(psql_q "SELECT coalesce(
                    (SELECT floor(extract(epoch FROM (now() - last_ok_at)))::bigint
                       FROM backup_schedule WHERE enabled AND last_ok_at IS NOT NULL
                      ORDER BY last_ok_at DESC LIMIT 1), $NEVER)")
    [[ "$out" =~ ^-?[0-9]+$ ]] && echo "$out" || echo -1
    ;;

  backup_result)
    # Scheduled backups off is not a failure to report here -- the age
    # item carries that. This answers only "did the last attempt work".
    count_q "SELECT coalesce(
               (SELECT (last_ok_at IS NOT NULL AND last_ok_at >= last_run_at)::int
                  FROM backup_schedule
                 WHERE enabled AND last_run_at IS NOT NULL
                 ORDER BY last_run_at DESC LIMIT 1), 1)"
    ;;

  certs_expiring)
    count_q "SELECT count(*) FROM certificate
              WHERE expires_on IS NOT NULL
                AND expires_on < now() + interval '14 days'"
    ;;

  certs_failing)
    count_q "SELECT count(*) FROM certificate
              WHERE auto_renew AND coalesce(last_error,'') <> ''"
    ;;

  logins_failed)
    count_q "SELECT count(*) FROM login_attempt
              WHERE NOT ok AND created_at > now() - interval '15 minutes'"
    ;;

  attacks_blocked)
    count_q "SELECT count(*) FROM waf_event
              WHERE NOT internal AND action = 'Prevent'
                AND at > now() - interval '1 hour'"
    ;;

  attacks_detected)
    count_q "SELECT count(*) FROM waf_event
              WHERE NOT internal AND action <> 'Prevent'
                AND at > now() - interval '1 hour'"
    ;;

  unblock_open)
    count_q "SELECT count(*) FROM unblock_request WHERE state = 'open'"
    ;;

  geoip_age)
    # build_epoch is when the database was compiled by whoever
    # published it, not when it was uploaded here. That is the number
    # that matters: a freshly uploaded file can be a year stale.
    out=$(psql_q "SELECT coalesce(
                    (SELECT floor(extract(epoch FROM (now() - to_timestamp(build_epoch))) / 86400)::bigint
                       FROM geoip_database WHERE build_epoch IS NOT NULL
                      ORDER BY uploaded_at DESC LIMIT 1), $NEVER)")
    [[ "$out" =~ ^-?[0-9]+$ ]] && echo "$out" || echo -1
    ;;

  *)
    echo "usage: $(basename "$0") {discovery|probe|cert_days <id>|backend_up <id>|...}" >&2
    exit 2
    ;;
esac
