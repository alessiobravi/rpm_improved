#!/bin/sh
# CrowdSec reaches njs through the environment, not through the bundle: an API
# key does not belong in a file that every revision copies across the fleet.
# rpm-proxy entrypoint.
#
# If a bundle has been activated, nginx runs FROM it, so an activation actually
# changes what is served. Before the first bundle lands, the image's baked
# config keeps the node serving rather than crash-looping.
set -e

# The cache outlives the image, and the nginx uid does not.
#
# This image installs nginx from Alpine's package and never pinned the
# uid it creates, so the same Dockerfile produces different numbers
# depending on when it was built: 0.7.8 shipped nginx as 100:101 and
# 0.8.0 as 101:102. The proxy cache lives on a volume that survives the
# upgrade, and nginx writes its directories mode 0700 -- so after a
# rebuild that moved the uid, nginx could not read its own cache.
#
# What that looks like is worth stating, because it is not a clean
# failure: requests that miss the cache are served normally, requests
# that hit an orphaned entry return 500, and the only hint is a [crit]
# line in the error log. Intermittent 500s on a subset of a site, after
# an upgrade that changed nothing about that site.
#
# Repaired here rather than in the image, because the image cannot fix
# a volume written by a previous version of itself. Idempotent: the
# find costs nothing when the ownership already matches, which is every
# start but the one after a uid shift.
NGINX_UID="$(id -u nginx 2>/dev/null || echo 0)"
CACHE_ROOT=/var/cache/nginx/rpm
if [ "$NGINX_UID" != "0" ] && [ -d "$CACHE_ROOT" ]; then
  if [ -n "$(find "$CACHE_ROOT" ! -user nginx -print -quit 2>/dev/null)" ]; then
    echo "rpm-proxy: cache is owned by another uid (nginx is now ${NGINX_UID}); taking it back" >&2
    chown -R nginx:nginx "$CACHE_ROOT" 2>/dev/null \
      && echo "rpm-proxy: cache ownership repaired" >&2 \
      || echo "rpm-proxy: WARNING could not repair cache ownership; cached responses may return 500" >&2
  fi
fi

BUNDLE_PREFIX=/var/lib/rpm/current
if [ -f "${BUNDLE_PREFIX}/nginx.conf" ]; then
  NGX_PREFIX="${BUNDLE_PREFIX}"
  NGX_CONF="${BUNDLE_PREFIX}/nginx.conf"
  echo "rpm-proxy: serving bundle $(readlink -f ${BUNDLE_PREFIX} 2>/dev/null || echo ${BUNDLE_PREFIX})" >&2
else
  # Leave the prefix alone. nginx resolves `modules/*.so`, `logs/error.log` and
  # temp paths RELATIVE to the prefix, so overriding it with /etc/nginx breaks
  # the image's own module loads.
  NGX_PREFIX=""
  NGX_CONF=""
  echo "rpm-proxy: no bundle activated yet, serving the image default" >&2
fi

# "true" as well as "1". .env.example documents this as true, so an
# installation that passes its .env through set it to exactly the value
# this test rejected -- and the agent then did not start at all, with no
# warning, leaving the proxy reachable on 80 and 443 and unreachable to
# the control plane. Off is off, and anything else is on, which is the
# reading that cannot fail quietly.
case "${RPM_AGENT_ENABLED:-1}" in
  0|false|FALSE|False|no|off|"") RPM_AGENT_ON=0 ;;
  *) RPM_AGENT_ON=1 ;;
esac
if [ "$RPM_AGENT_ON" = "1" ]; then
  set -- reload-agent \
    -listen "${RPM_AGENT_LISTEN:-0.0.0.0:9443}" \
    -root /var/lib/rpm \
    -live-prefix "${NGX_PREFIX}" \
    -live-conf "${NGX_CONF}" \
    -appsec-policy-dir "${RPM_APPSEC_POLICY_DIR:-}"

  # Per-host request counts. nginx keeps them in a shared dict and
  # serves them on its loopback listener; the agent reports them and
  # the panel stores deltas. Defaulted rather than optional: a proxy
  # that does not report traffic makes every rate on every screen
  # read zero, and nothing says why.
  #
  # The default names the listener rpm-core renders. This used to be
  # derived from a URL that no longer exists, which would have left
  # counters quietly unset.
  set -- "$@" -counters-url "${RPM_COUNTERS_URL:-http://127.0.0.1:8081/__rpm/counters}"

  # Readable, not merely named. These three have defaults in
  # .env.example, and an installation that passes its .env through to
  # this container therefore sets them on a proxy that was never
  # enrolled and has no such files. The agent then started with
  # credentials it could not load, exited, and every apply afterwards
  # failed with "node local unreachable" -- a working local proxy made
  # unreachable by three paths that pointed at nothing.
  if [ -r "${RPM_AGENT_CA:-}" ] && [ -r "${RPM_AGENT_CERT:-}" ] && [ -r "${RPM_AGENT_KEY:-}" ]; then
    set -- "$@" -ca "${RPM_AGENT_CA}" -cert "${RPM_AGENT_CERT}" -key "${RPM_AGENT_KEY}"
  else
    echo "WARNING: reload-agent starting WITHOUT mTLS (ADR-005 requires it in a deployment)" >&2
    set -- "$@" -insecure
  fi
  "$@" &
fi

# The watchdog runs beside nginx, not in front of it: nginx stays PID 1
# so that ending it still restarts the container, and so that a crash is
# handled by the supervisor rather than by a shell holding the slot.
/usr/local/bin/attachment-watchdog &

if [ -n "${NGX_PREFIX}" ]; then
  # -e for the same reason the agent passes it to `nginx -t`: nginx opens its
  # prefix-relative default error log BEFORE parsing the config, so running from
  # a bundle prefix dies on a missing <bundle>/logs/error.log.
  exec nginx -p "${NGX_PREFIX}" -c "${NGX_CONF}" -e /var/log/nginx/error.log -g 'daemon off;'
else
  exec nginx -g 'daemon off;'
fi
