#!/usr/bin/env bash
# Gate 5 (proxy_cache alongside the WAF) and gate 6 (attachment survives SIGHUP reload).
# Both carry architectural risk, not cosmetic risk:
#   - if a cached HIT skips inspection, caching is a WAF bypass
#   - if the attachment loses IPC on reload, the whole bundle/reload protocol is wrong
set -uo pipefail
B="http://127.0.0.1:8080"
SQLI="%27%20UNION%20SELECT%20NULL%2Cversion%28%29--"
pass=0; fail=0
ok(){ printf '  PASS  %-50s %s\n' "$1" "$2"; pass=$((pass+1)); }
no(){ printf '  FAIL  %-50s %s\n' "$1" "$2"; fail=$((fail+1)); }
code(){ curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }
cachehdr(){ curl -s -D- -o /dev/null --max-time 10 "$@" | tr -d '\r' | sed -n 's/^X-Cache-Status: //p'; }

echo "== gate 5: proxy_cache =="
U="$B/cache-probe-$RANDOM"
c1=$(cachehdr "$U"); c2=$(cachehdr "$U")
[ "$c1" = "MISS" ] && ok "first request is a MISS" "$c1" || no "first request is a MISS" "${c1:-none}"
[ "$c2" = "HIT" ]  && ok "second request is a HIT"  "$c2" || no "second request is a HIT"  "${c2:-none}"

echo
echo "== gate 5b: a cached HIT must STILL be inspected (WAF bypass check) =="
# The cache key is scheme+method+host+uri -- it does NOT include headers. So this
# request hits the warm cache entry above while carrying an attack in a header.
# 403 => inspection happens before the cache lookup.
# 200 => cached responses bypass the WAF. That would be a security hole.
hdr_code=$(code -H "User-Agent: ' UNION SELECT NULL,version()--" "$U")
hdr_cache=$(curl -s -D- -o /dev/null --max-time 10 -H "User-Agent: ' UNION SELECT NULL,version()--" "$U" | tr -d '\r' | sed -n 's/^X-Cache-Status: //p')
if [ "$hdr_code" = "403" ]; then ok "attack in header blocked despite warm cache" "403"
else no "attack in header blocked despite warm cache" "got $hdr_code, cache=${hdr_cache:-none} -- WAF BYPASS"; fi

echo
echo "== gate 5c: blocked responses must not poison the cache =="
a1=$(code "$B/poison-$RANDOM?q=$SQLI")
clean=$(code "$B/")
[ "$a1" = "403" ] && ok "attack blocked" "403" || no "attack blocked" "$a1"
[ "$clean" = "200" ] && ok "clean traffic unaffected afterwards" "200" || no "clean traffic unaffected afterwards" "$clean"

echo
echo "== gate 6: attachment survives nginx -s reload =="
for i in 1 2 3; do
  docker exec rpm-lab-proxy nginx -s reload 2>/dev/null
  sleep 4
  a=$(code "$B/after-reload-$i?q=$SQLI")
  c=$(code "$B/")
  [ "$a" = "403" ] && ok "reload #$i: attack still blocked" "403" || no "reload #$i: attack still blocked" "$a"
  [ "$c" = "200" ] && ok "reload #$i: clean still served"  "200" || no "reload #$i: clean still served"  "$c"
done

echo
echo "== gate 6b: workers re-registered with the agent after reload =="
reg=$(docker compose logs rpm-proxy 2>/dev/null | grep -c 'successfully registered to nano service')
[ "$reg" -ge 2 ] && ok "attachment registrations observed" "$reg" || no "attachment registrations observed" "$reg"

echo
echo "-- $pass passed, $fail failed --"
[ "$fail" -eq 0 ]
