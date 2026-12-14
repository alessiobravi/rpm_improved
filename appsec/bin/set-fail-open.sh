#!/bin/sh
# Raises the window the attachment waits for a verdict before letting
# a request through uninspected.
#
# The attachment ships with 50ms, and 50ms is not enough: measured on
# a two-core proxy, back-to-back attacks had 9 of 30 pass without
# being looked at, while the same attacks paced one per 300ms had 0
# of 40 pass. Anybody who can generate load can raise their own odds
# of getting through.
#
# This could not be changed from the policy, and a long comment in
# local_policy.yaml.tmpl said so. That was right about the policy and
# wrong about the conclusion: the value is read from the HTTP
# transaction handler's OWN configuration file, where setting it does
# work -- confirmed on a running agent, 50 to 2000 and back.
#
# It runs as a watcher rather than once at start, because /etc/cp does
# not exist in this image: the installers create it on first boot, so
# a one-shot at start-up finds nothing and silently does nothing. That
# was the first version of this script, and it would have left every
# fresh installation on 50ms while appearing to be configured.
#
# RPM_WAF_FAIL_OPEN_MS=0 leaves the shipped 50ms alone.
set -u

CONF=/etc/cp/conf/cp-nano-http-transaction-handler-conf.json

# Where the value comes from, in order:
#
#   1. /ext/appsec/fail-open-ms, written by rpm-core when somebody
#      changes the setting in the interface. This is the one that lets
#      the window be changed while traffic is flowing.
#   2. RPM_WAF_FAIL_OPEN_MS, for a deployment with no control plane
#      sharing this volume.
#   3. 500, measured to inspect reliably where the shipped 50 did not.
SHARED=/ext/appsec/fail-open-ms
SHARED_MODE=/ext/appsec/fail-mode
read_wanted() {
  if [ -r "$SHARED" ]; then
    v="$(tr -dc 0-9 < "$SHARED" | head -c 6)"
    [ -n "$v" ] && { echo "$v"; return; }
  fi
  echo "${RPM_WAF_FAIL_OPEN_MS:-500}"
}
MS="$(read_wanted)"

case "$MS" in
  ''|*[!0-9]*)
    echo "set-fail-open: RPM_WAF_FAIL_OPEN_MS must be a number, got '$MS'" >&2
    exit 0 ;;
esac
[ "$MS" = "0" ] && exit 0

# Up to two minutes for the installers to lay the file down, then give
# up quietly: the agent must come up either way, and an inspection
# window is not worth refusing to start over.
i=0
while [ ! -f "$CONF" ] && [ "$i" -lt 120 ]; do
  sleep 1
  i=$((i + 1))
done
[ -f "$CONF" ] || { echo "set-fail-open: $CONF never appeared; left at the shipped 50ms" >&2; exit 0; }

apply() {
  # The bundle wins over the environment: it is what the panel last
  # saved, and it reaches every node. The variable is the fallback for
  # an install whose control plane has not applied yet.
  wanted_mode="${RPM_WAF_FAIL_MODE:-closed}"
  if [ -r "$SHARED_MODE" ]; then
    m="$(tr -d '[:space:]' < "$SHARED_MODE" 2>/dev/null)"
    case "$m" in open|closed) wanted_mode="$m" ;; esac
  fi
  python3 - "$CONF" "$1" "$wanted_mode" <<'PY'
import json, sys
path, ms, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3].strip().lower()
try:
    with open(path) as f:
        conf = json.load(f)
except Exception as e:
    print("set-fail-open: cannot read %s: %s" % (path, e), file=sys.stderr)
    raise SystemExit(1)
# Fail CLOSED by default.
#
# open-appsec passes a request when no verdict arrives in time. That
# is its default and Nginx Proxy Manager's, and it is a reasonable one
# for a proxy whose job is to stay up. It is the wrong one for a
# product whose job is to refuse things: a WAF that lets an attack
# through because it was busy has not failed safe, it has failed
# quietly, and the request it let through is the one that mattered.
#
# Why this key and not a documented setting: upstream reads the flag
# from two places, in this order (nginx_attachment_config.cc):
#
#   getAttachmentConf<bool>(true,                              <- default
#                           "agent.failOpenState.nginxModule", <- profile setting
#                           "HTTP manager", "Fail Open Mode state")  <- this
#
# getAttachmentConf resolves the profile setting FIRST and passes it as
# the default for the config lookup, so the config key wins over it. The
# documented route -- the Behavior Upon Failure page in the central
# WebUI -- writes the profile setting, which is the weaker of the two
# and needs an install tied to their management. The local policy file
# cannot carry it at all: the local generator hardcodes a single
# "agent.test.policy" setting and nothing else. So for a self-managed
# install this key is not a workaround, it is the only route, and the
# one that takes precedence.
#
# One upstream wrinkle: setFailOpenWaitMode() reads this same key for
# is_fail_open_mode_hold_enabled while reading a different profile
# setting, and no "Fail Open Wait Mode state" key exists anywhere. One
# key therefore flips both, which is why the attachment reports
# is_fail_open_mode_hold_enabled 0 alongside the one we asked for.
#
# RPM_WAF_FAIL_MODE=open restores the upstream behaviour for anyone
# who would rather serve a request than be certain about it.
hm = conf.setdefault("HTTP manager", {})
closed = mode not in ("open", "fail-open", "0", "false", "no")
if (hm.get("Fail Open timeout msec", [{}])[0].get("value") == ms
        and hm.get("Fail Open Mode state", [{}])[0].get("value") == (not closed)):
    raise SystemExit(2)          # already ours; nothing to restart
hm["Fail Open Mode state"] = [{"value": not closed}]
hm["Fail Open timeout msec"] = [{"value": ms}]
hm["Fail Open wait timeout msec"] = [{"value": ms * 2}]
with open(path, "w") as f:
    json.dump(conf, f, indent=4)
print("set-fail-open: a verdict has %dms; without one the request is %s"
      % (ms, "refused" if closed else "let through"), file=sys.stderr)
PY

  case $? in
    0)
      # The handler reads this at start, so it has to be restarted to
      # pick it up. The orchestrator supervises it and brings it back.
      if pkill -f cp-nano-http-transaction-handler 2>/dev/null; then
        echo "set-fail-open: restarted the transaction handler to apply it"
        # Wait for it. While the handler is down the attachment has
        # nobody to ask, and under fail-closed nginx does not refuse
        # those requests -- it waits, and goes on waiting after the
        # handler returns. A proxy restarted inside that gap serves
        # nothing until it is restarted again, which is a strange way
        # to learn that a setting was applied.
        w=0
        while [ "$w" -lt 60 ]; do
          pgrep -f cp-nano-http-transaction-handler >/dev/null 2>&1 && break
          sleep 1
          w=$((w + 1))
        done
        [ "$w" -lt 60 ] || echo "set-fail-open: the handler has not come back" >&2
      fi
      ;;
    2) : ;;  # already what we want
  esac
}

apply "$MS"

# Then keep watching, because the setting is in the interface now.
#
# Without this the value would be whatever it was when the container
# started, and a setting that needs a container recreated to take
# effect is a setting people stop trusting. Thirty seconds is slower
# than a click and far cheaper than a poll-per-second on a path that
# changes a few times a year.
while sleep 30; do
  want="$(read_wanted)"
  [ "$want" = "0" ] && continue
  [ "$want" = "$MS" ] && continue
  MS="$want"
  apply "$MS"
done
