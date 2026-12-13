#!/usr/bin/env bash
# Measures the WAF enforcement gap opened by `nginx -s reload`.
# Run from deploy/lab. See docs/adr/0011.
#
# Background: on reload, new worker processes re-register with the agent and log
# "Reconfiguring the local NGINX attachment state" while the old workers finish.
# During the handover there is a window in which requests are served WITHOUT
# inspection. A single probe will usually miss it -- poll at sub-second intervals.
set -uo pipefail
SQLI="%27%20UNION%20SELECT%20NULL%2Cversion%28%29--"
BASE="${BASE:-http://127.0.0.1:8080}"
SAMPLES="${SAMPLES:-200}"
docker exec rpm-lab-proxy nginx -s reload 2>/dev/null
start=$(date +%s%N); unprot=0; first=""; last=""
for i in $(seq 1 "$SAMPLES"); do
  t=$(( ($(date +%s%N) - start) / 1000000 ))
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE/gap-$i-$RANDOM?q=$SQLI")
  if [ "$c" != "403" ]; then unprot=$((unprot+1)); [ -z "$first" ] && first=$t; last=$t; fi
  sleep 0.25
done
echo "$unprot/$SAMPLES requests unprotected"
[ -n "$first" ] && echo "gap from ${first}ms to ${last}ms after reload" || echo "no gap observed this run"
[ "$unprot" -eq 0 ]
