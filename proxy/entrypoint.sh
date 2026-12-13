#!/bin/sh
# CrowdSec reaches njs through the environment, not through the bundle: an API
# key does not belong in a file that every revision copies across the fleet.
# rpm-proxy entrypoint.
#
# If a bundle has been activated, nginx runs FROM it, so an activation actually
# changes what is served. Before the first bundle lands, the image's baked
# config keeps the node serving rather than crash-looping.
set -e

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

if [ "${RPM_AGENT_ENABLED:-1}" = "1" ]; then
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

  if [ -n "${RPM_AGENT_CA:-}" ] && [ -n "${RPM_AGENT_CERT:-}" ] && [ -n "${RPM_AGENT_KEY:-}" ]; then
    set -- "$@" -ca "${RPM_AGENT_CA}" -cert "${RPM_AGENT_CERT}" -key "${RPM_AGENT_KEY}"
  else
    echo "WARNING: reload-agent starting WITHOUT mTLS (ADR-005 requires it in a deployment)" >&2
    set -- "$@" -insecure
  fi
  "$@" &
fi

if [ -n "${NGX_PREFIX}" ]; then
  # -e for the same reason the agent passes it to `nginx -t`: nginx opens its
  # prefix-relative default error log BEFORE parsing the config, so running from
  # a bundle prefix dies on a missing <bundle>/logs/error.log.
  exec nginx -p "${NGX_PREFIX}" -c "${NGX_CONF}" -e /var/log/nginx/error.log -g 'daemon off;'
else
  exec nginx -g 'daemon off;'
fi
