#!/bin/sh
# Prove the SIEM feed by listening to it.
#
# Stands up a syslog sink on the proxy network, points the panel at it,
# fires a real attack, changes a setting, and reads back what arrived.
# Nothing is asserted that was not received.
set -eu

PW="${1:?usage: siem-smoke.sh <panel-password>}"
cd /root/rpm-improved
B=http://127.0.0.1:81/api/v1
J=/tmp/siem.jar
SINK=siem-sink
NET=rpm_management   # the network rpm-core is actually on

cleanup() { docker rm -f "$SINK" >/dev/null 2>&1 || true; }
trap cleanup EXIT

cleanup
docker run -d --name "$SINK" --network "$NET" alpine \
  sh -c 'apk add -q --no-cache socat && exec socat -u UDP-RECV:514,reuseaddr OPEN:/tmp/siem.log,creat,append' >/dev/null
for i in 1 2 3 4 5 6 7 8 9 10; do
  docker exec "$SINK" sh -c 'command -v socat >/dev/null' 2>/dev/null && break
  sleep 3
done
docker exec "$SINK" sh -c 'command -v socat >/dev/null' || {
  echo "  the sink never came up"; docker logs "$SINK" | tail -3; exit 1; }
echo "  sink listening on $NET:514/udp"

rm -f "$J"
curl -fsS -c "$J" -o /dev/null -X POST "$B/auth/login" \
  -H 'Content-Type: application/json' -H 'X-RPM-CSRF: 1' \
  --data "{\"email\":\"alessio@bravi.org\",\"password\":$(printf '%s' "$PW" | sed 's/.*/"&"/')}"

echo "=== pointing the panel at the sink ==="
curl -fsS -b "$J" "$B/settings" -o /tmp/set.json
python3 - <<'PY'
import json
d = json.load(open('/tmp/set.json'))
keep = ['global_allowlist','trusted_proxies','geoip_database','geoip_sha256',
        'waf_fail_open_ms','waf_fail_mode','status_page_enabled','status_page_title',
        'acme_enabled','acme_email','acme_directory']
o = {k: d.get(k) for k in keep}
o['geoip_updated_at'] = None
o.update({'siem_enabled': True, 'siem_host': 'siem-sink', 'siem_port': 514,
          'siem_protocol': 'udp', 'siem_audit': True})
json.dump(o, open('/tmp/setn.json', 'w'))
PY
curl -fsS -b "$J" -H 'X-RPM-CSRF: 1' -H 'Content-Type: application/json' \
  -X PUT "$B/settings" --data-binary @/tmp/setn.json -o /dev/null
echo "  saved"

echo "=== the test button's endpoint ==="
curl -s -b "$J" -H 'X-RPM-CSRF: 1' -H 'Content-Type: application/json' \
  -X POST "$B/siem/test" \
  --data '{"siem_host":"siem-sink","siem_port":514,"siem_protocol":"udp"}' \
  -w '  POST /siem/test -> %{http_code}\n' -o /dev/null

echo "=== waiting for the forwarder to pick up the settings ==="
sleep 25

echo "=== firing a real attack ==="
curl -s -o /dev/null -H 'Host: lab.example.test' \
  'http://127.0.0.1:80/?f=../../../../etc/passwd' --max-time 15 || true

echo "=== and changing something, for the audit feed ==="
curl -fsS -b "$J" -H 'X-RPM-CSRF: 1' -H 'Content-Type: application/json' \
  -X PUT "$B/settings" --data-binary @/tmp/setn.json -o /dev/null
sleep 18

echo
echo "=== what the collector received ==="
docker exec "$SINK" sh -c 'wc -l < /tmp/siem.log 2>/dev/null || echo 0' | sed 's/^/  lines: /'
for kind in test attack audit; do
  n=$(docker exec "$SINK" sh -c "grep -c '\"event\":\"$kind\"' /tmp/siem.log 2>/dev/null || echo 0")
  printf '  %-7s %s\n' "$kind" "$n"
done
echo
echo "=== one line, as a collector sees it ==="
docker exec "$SINK" sh -c 'grep "\"event\":\"attack\"" /tmp/siem.log 2>/dev/null | tail -1' \
  | cut -c1-300 | sed 's/^/  /'
