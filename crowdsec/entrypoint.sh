#!/bin/sh
# Start CrowdSec in a container.
#
# The Debian package assumes systemd and a first-boot registration that writes
# into /etc and /var/lib. Both are volumes here, so registration has to be
# idempotent: it runs when the credentials are absent and is skipped when they
# are already there, otherwise every restart would orphan the previous machine.
set -eu

CONFIG=/etc/crowdsec
DATA=/var/lib/crowdsec/data
mkdir -p "$DATA" "$CONFIG"

# The package configures the local API on 127.0.0.1, which is right for a
# host install and useless in a container: no other container can reach it,
# and the bouncers all live in other containers. Bound to the container's own
# network instead -- still not published to the host unless compose says so.
LISTEN="${LAPI_LISTEN:-0.0.0.0:8080}"
if [ -f "$CONFIG/config.yaml" ]; then
    sed -i "s|^\( *listen_uri:\).*|\1 ${LISTEN}|" "$CONFIG/config.yaml"
    echo "rpm-crowdsec: local API listening on ${LISTEN}"
fi

# ---------------------------------------------------------------- machine
if ! grep -qs "^[[:space:]]*login:" "$CONFIG/local_api_credentials.yaml"; then
    echo "rpm-crowdsec: registering the local machine (first start)"
    cscli machines add --auto --force
fi

# ---------------------------------------------------------------- CAPI
# The Central API: the community blocklist, and the thing console
# enrolment is refused without.
#
# The package ships an empty online_api_credentials.yaml, so CrowdSec
# runs quite happily with no CAPI at all -- and then `cscli console
# enroll` answers "the Central API (CAPI) must be configured with
# 'cscli capi register'", and the free list every installation expects
# is simply absent. Registering is what the upstream container does on
# first start, and what a reverse proxy manager offering IP reputation
# has to do to offer any.
#
# Set RPM_CROWDSEC_CAPI=false to keep this installation off it: that
# also stops signals being shared, which is the trade the community
# list is built on.
case "${RPM_CROWDSEC_CAPI:-true}" in
  0|false|FALSE|False|no|off)
      echo "rpm-crowdsec: CAPI registration disabled; no community blocklist" ;;
  *)
      if cscli capi status >/dev/null 2>&1; then
          echo "rpm-crowdsec: already registered with the Central API"
      else
          echo "rpm-crowdsec: registering with the Central API (community blocklist)"
          # Keep what it said. The reason was thrown away here, so a refusal
          # from the Central API arrived as "registration failed" and nothing
          # else -- and the actual answer, a 403, is the one that tells you
          # an engine from this address is already registered and that the
          # stale one has to go from the console first.
          if ! capi_err="$(cscli capi register 2>&1)"; then
              echo "rpm-crowdsec: CAPI registration failed; the community list will be empty" >&2
              echo "rpm-crowdsec: $(printf '%s' "$capi_err" | tail -1)" >&2
              case "$capi_err" in
                *403*|*Forbidden*)
                  echo "rpm-crowdsec: a 403 here is the Central API rate-limiting this" >&2
                  echo "rpm-crowdsec: address, not a problem with this installation. It is" >&2
                  echo "rpm-crowdsec: triggered by repeated registrations or a restart" >&2
                  echo "rpm-crowdsec: loop, and clears by itself in about an hour. Wait," >&2
                  echo "rpm-crowdsec: then restart this container ONCE." >&2 ;;
              esac
          fi
      fi ;;
esac

# ---------------------------------------------------------------- bouncers
# A bouncer key supplied by the environment is registered once and reused, so
# the proxies' configuration does not change every time this container is
# replaced. Generated keys would mean re-rolling every bouncer on restart.
if [ -n "${BOUNCER_KEYS:-}" ]; then
    for entry in $BOUNCER_KEYS; do
        name="${entry%%:*}"
        key="${entry#*:}"
        if [ "$name" = "$key" ] || [ -z "$key" ]; then
            echo "rpm-crowdsec: BOUNCER_KEYS entry '$entry' is not name:key; skipping" >&2
            continue
        fi
        if cscli bouncers list -o json 2>/dev/null | grep -q "\"name\": *\"$name\""; then
            echo "rpm-crowdsec: bouncer $name already registered"
        else
            echo "rpm-crowdsec: registering bouncer $name"
            cscli bouncers add "$name" --key "$key" >/dev/null
        fi
    done
fi

# ---------------------------------------------------------------- machines
# Machines that may CREATE decisions, as opposed to bouncers that only read
# them. Registered once and reused, so replacing this container does not
# invalidate the panel's credentials.
if [ -n "${MACHINES:-}" ]; then
    for entry in $MACHINES; do
        name="${entry%%:*}"
        pass="${entry#*:}"
        if [ "$name" = "$pass" ] || [ -z "$pass" ]; then
            echo "rpm-crowdsec: MACHINES entry '$entry' is not name:password; skipping" >&2
            continue
        fi
        if cscli machines list -o json 2>/dev/null | grep -q "\"machineId\": *\"$name\""; then
            echo "rpm-crowdsec: machine $name already registered"
        else
            echo "rpm-crowdsec: registering machine $name"
            cscli machines add "$name" --password "$pass" --force >/dev/null 2>&1 || \
                echo "rpm-crowdsec: could not register machine $name" >&2
        fi
    done
fi

# ----------------------------------------------------------------- hub index
# Before anything is installed, and before crowdsec starts. A fresh
# volume has no index, every install then fails, and crowdsec exits
# with "invalid hub index". Cheap when the index is already current.
cscli hub update >/dev/null 2>&1 || \
    echo "rpm-crowdsec: could not reach the hub; using whatever index is on disk"

# ...and if nothing is on disk, put something there.
#
# crowdsec exits FATAL on "invalid hub index: unable to read index
# file" and the restart policy brings it straight back, so a host that
# cannot reach the hub at first start -- restricted egress, an outage,
# or the CDN answering 403, which it does under load -- got a
# crash-looping container and no reputation engine at all. An empty
# index is a valid one: it parses, crowdsec starts, scenarios already
# installed keep working, and the next successful update fills it in.
HUB_INDEX="$CONFIG/hub/.index.json"
if [ ! -s "$HUB_INDEX" ]; then
    echo "rpm-crowdsec: no hub index; starting with an empty one so this stays up" >&2
    mkdir -p "$(dirname "$HUB_INDEX")"
    printf '{}' > "$HUB_INDEX"
fi >&2

# -------------------------------------------------------------------- appsec
# The inband inspection engine, off unless asked for.
#
# Two configs, and the difference matters when exempting a rule:
#
#   appsec-default  blocks INLINE on vpatch and generic rules. A match
#                   is a 403 on that request.
#   crs             scores OUT OF BAND. A match does not refuse the
#                   request; it feeds a scenario that bans the address
#                   minutes later. That is why a CRS false positive
#                   shows up as a ban rather than a blocked request --
#                   and why exempting a CRS rule removes an OUT-OF-BAND
#                   rule. Removing the inband one instead does nothing
#                   at all, silently.
#
# The rules are installed here rather than assumed: appsec-default
# references crowdsecurity/experimental-*, and without it the whole
# acquisition fails to load and CrowdSec refuses to start.
if [ "${APPSEC_ENABLED:-false}" = "true" ]; then
    for c in crowdsecurity/appsec-default crowdsecurity/crs; do
        cscli appsec-configs install "$c" >/dev/null 2>&1 || true
    done
    for r in crowdsecurity/experimental-no-user-agent crowdsecurity/crs; do
        cscli appsec-rules install "$r" >/dev/null 2>&1 || true
    done
    for col in crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules; do
        cscli collections install "$col" >/dev/null 2>&1 || true
    done

    mkdir -p "$CONFIG/acquis.d"
    if [ -f "$CONFIG/appsec-configs/rpm-crs.yaml" ]; then
        CRS_CONF="rpm/crs"
    else
        CRS_CONF="crowdsecurity/crs"
    fi
    cat > "$CONFIG/acquis.d/appsec.yaml" <<EOF
appsec_configs:
  - crowdsecurity/appsec-default
  - ${CRS_CONF}
labels:
  type: appsec
listen_addr: 0.0.0.0:${APPSEC_PORT:-7422}
source: appsec
EOF

    # A key of its own, so the inspection call and the decision poll can
    # be revoked separately.
    if [ -n "${APPSEC_BOUNCER_KEY:-}" ]; then
        cscli bouncers add rpm-appsec --key "$APPSEC_BOUNCER_KEY" >/dev/null 2>&1 || true
    fi

    # Refuse to start on a broken acquisition rather than take the
    # whole engine down with it: without appsec the edge still has IP
    # reputation, with a broken config it has nothing.
    if ! crowdsec -t >/dev/null 2>&1; then
        echo "rpm-crowdsec: appsec config did not validate; disabling it and continuing" >&2
        rm -f "$CONFIG/acquis.d/appsec.yaml"
    else
        echo "rpm-crowdsec: appsec listening on ${APPSEC_PORT:-7422}"
    fi
fi

# ------------------------------------------------------------- access logs
# What the scenarios read.
#
# AppSec judges ONE request: this path, this body, now. A scenario reads
# a stream and sees what one request cannot -- forty 404s in ten seconds
# is a scanner, and no single one of those requests is an attack. Those
# scenarios come from collections like crowdsecurity/nginx, and they are
# parsers over LOG LINES. Installed without a log source they sit there
# doing nothing, which is what they did here: the only acquisition was
# appsec, so every log-based collection an operator switched on was
# inert and nothing said so.
#
# Syslog rather than a shared file, because the fleet has more than one
# proxy and they do not share a filesystem with the engine. The proxy
# sends a second access_log in combined format -- its own is JSON, which
# these parsers do not read -- and that is the only thing on this port.
if [ "${ACCESSLOG_ENABLED:-true}" = "true" ]; then
    for c in crowdsecurity/syslog-logs crowdsecurity/nginx crowdsecurity/base-http-scenarios; do
        cscli collections install "$c" >/dev/null 2>&1 \
            || cscli parsers install "$c" >/dev/null 2>&1 || true
    done

    mkdir -p "$CONFIG/acquis.d"
    cat > "$CONFIG/acquis.d/nginx-syslog.yaml" <<EOF
source: syslog
listen_addr: 0.0.0.0
listen_port: ${ACCESSLOG_PORT:-514}
labels:
  type: syslog
EOF

    # Same contract as appsec above: a broken acquisition must not take
    # the engine down. Without this the edge keeps IP reputation and
    # request inspection; with a config that will not load it has none.
    if ! crowdsec -t >/dev/null 2>&1; then
        echo "rpm-crowdsec: access-log acquisition did not validate; disabling it" >&2
        rm -f "$CONFIG/acquis.d/nginx-syslog.yaml"
    else
        echo "rpm-crowdsec: reading access logs on syslog ${ACCESSLOG_PORT:-514}/udp"
    fi
fi

# ------------------------------------------------------------------- console
# Optional, and off unless a key is given.
#
# Without this, CrowdSec still gets the community blocklist through the
# Central API -- the aggregated addresses other installations have reported.
# That is one list. Enrolling a free console account additionally unlocks the
# blocklist catalogue: third-party and specialised lists subscribed in the
# console and pulled down by this LAPI, which is considerably more than the
# one.
#
# It is opt-in because it is the second thing in this product that talks to
# somebody else's server, and because enrolling associates this installation
# with an account. Nothing here enrolls on its own.
if [ -n "${CROWDSEC_ENROLL_KEY:-}" ] && [ ! -f "$CONFIG/.rpm-enrolled" ]; then
    name="${CROWDSEC_ENROLL_NAME:-rpm-improved}"
    if cscli console enroll --name "$name" "$CROWDSEC_ENROLL_KEY" >/dev/null 2>&1; then
        : > "$CONFIG/.rpm-enrolled"
        echo "rpm-crowdsec: enrolled in the console as '$name'"
        echo "rpm-crowdsec: accept it in the console, then subscribe blocklists there"
    else
        # Not fatal. An installation that cannot enrol still filters on the
        # community list, and failing to start over this would be worse.
        echo "rpm-crowdsec: console enrolment failed; continuing with the community list only" >&2
    fi
fi

# ---------------------------------------------------------------- collections
# Installed on every start rather than only the first: an upgrade that adds a
# collection to the list should take effect without anyone recreating volumes.
#
# This is the floor, not the whole story: with the control volume
# mounted, the panel's chosen collections are installed on top of
# these by rpm-csctl-watch. The variable is what a deployment without
# the panel still gets.
if [ -n "${COLLECTIONS:-}" ]; then
    for c in $COLLECTIONS; do
        cscli collections install "$c" >/dev/null 2>&1 || \
            echo "rpm-crowdsec: could not install collection $c" >&2
    done
    cscli hub update >/dev/null 2>&1 || true
fi

# ------------------------------------------------------------------- geolite2
# The GeoLite2 databases arrive 0600 and owned by root, which means the panel
# -- running unprivileged, with this directory mounted read-only -- cannot
# read them. They hold no secret: it is a published geolocation database, the
# same bytes every CrowdSec installation receives. Making them readable is
# what lets country rules work without asking the operator to open a second
# MaxMind account for a copy of a file already on this host.
#
# A background loop, not a one-off: CrowdSec re-downloads them on its own
# schedule and each new file arrives 0600 again.
(
    while :; do
        # The databases and the lists the collections bring with them.
        # None of it is secret: it is published threat intelligence, the
        # same bytes every CrowdSec installation receives. Readable so
        # the panel can report what is installed and how big it is.
        for f in "$DATA"/GeoLite2-*.mmdb "$DATA"/*.txt "$DATA"/*.json "$DATA"/*.regex; do
            [ -f "$f" ] && chmod 0644 "$f" 2>/dev/null || true
        done
        sleep 3600
    done
) &

# Applies what the panel asks for, when the control volume is
# mounted. Exits immediately when it is not, so an installation that
# has not added it is unaffected.
/usr/local/bin/rpm-csctl-watch &

echo "rpm-crowdsec: $(cscli version 2>/dev/null | head -1)"
exec crowdsec -c "$CONFIG/config.yaml"
