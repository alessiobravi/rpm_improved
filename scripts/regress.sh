# End-to-end regression against a running lab.
#
# Run it ON the proxy host, where the containers are:
#   scp scripts/regress.sh root@<host>:/tmp/ && ssh root@<host> bash /tmp/regress.sh
#
# It exercises the product through a real proxy rather than through the API
# alone, because every significant bug in this project has been of the shape
# "the API accepted it and nginx never saw it".
#
# It assumes the representative lab configuration, which
# scripts/lab-fixture.sh builds from nothing. A failure is either a
# regression or a drifted fixture -- check the host's configuration
# before assuming the former.
#
# Checks that need a PUBLIC name and a real certificate are skipped when
# one is not reachable, rather than failing: a trusted chain and the
# response headers a browser actually receives cannot be observed from
# inside the lab network. Set RPM_PUBLIC_HOST to point them somewhere.
#
# Several checks here exist because the thing they test shipped broken:
# caching that never rendered, HSTS deleted by an unrelated location
# header, a snippet that could escape its server block. Each was found by
# hand, late, after the feature had been called verified. That is what
# this file is for.
set -euo pipefail
IP=$(docker inspect rpm-lab-core --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' | awk '{print $1}')
B="http://$IP:8081/api/v1"; T=$(cat "${RPM_LAB_STATE:-/opt/rpm-lab}/m1tok" 2>/dev/null || cat /tmp/m1tok)
A=(-H "Authorization: Bearer $T")
S='%27%20UNION%20SELECT%20NULL%2Cversion%28%29--'
pass=0; fail=0
chk() { # name expected actual
  if [ "$2" = "$3" ]; then printf "   ok   %-46s %s\n" "$1" "$3"; pass=$((pass+1));
  else printf "   FAIL %-46s got %s want %s\n" "$1" "$3" "$2"; fail=$((fail+1)); fi
}
code() { docker exec rpm-lab-proxy-b wget -T 6 -t 1 -S -O /dev/null --header="Host: $1" "http://rpm-proxy$2" 2>&1 | grep -m1 -oE "HTTP/1.1 [0-9]+" | awk '{print $2}'; }
api()  { curl -s -o /dev/null -w "%{http_code}" "${A[@]}" "$B$1"; }
mut() { # method path json -> http code
  curl -s -o /dev/null -w '%{http_code}' "${A[@]}" -H 'Content-Type: application/json' \
    -X "$1" "$B$2" --data-binary "$3"
}

# The PUBLIC name, over real TLS. Some things can only be checked from
# outside: a trusted certificate chain, and response headers as a browser
# actually receives them.
PUB="${RPM_PUBLIC_HOST:-rpm.example.net}"
# The lab publishes 443 on loopback only, so the public name is resolved
# there. Override RPM_PUBLIC_RESOLVE to point the suite at a real fleet.
RESOLVE="${RPM_PUBLIC_RESOLVE:---resolve $PUB:443:127.0.0.1 --resolve $PUB:80:127.0.0.1}"
pub()  { curl -s $RESOLVE -o /dev/null -w "%{http_code}" --max-time 12 "https://$PUB$1"; }
hdr()  { curl -s $RESOLVE -D- -o /dev/null --max-time 12 "https://$PUB${2:-/}" | grep -ic "^$1:" | tr -d " "; }
body() { curl -s $RESOLVE --max-time 12 "https://$PUB${1:-/}"; }
# Which backend served a request, by the marker each test backend prints.
which_be() { body "${1:-/}" | grep -oE "web-[abc]" | head -1; }
# A fresh cookie jar per session, so affinity can be observed.
sess() { # jar, path -> backend
  curl -s $RESOLVE -b "$1" -c "$1" --max-time 12 "https://$PUB${2:-/}" | grep -oE "web-[abc]" | head -1
}
have_pub() { curl -s $RESOLVE -o /dev/null --max-time 8 "https://$PUB/" 2>/dev/null; }
skipped=0
skip() { skipped=$((skipped+1)); printf "   skip %-46s %s\n" "$1" "$2"; }

# Wait until every node is serving the revision the database intends.
#
# wait_ready below answers "is the fleet in step", which a node can
# satisfy while still running the bundle from before the last apply.
# These checks prove that a per-host mode genuinely differs, so they
# need the configuration that was just applied, not merely a working
# one.
wait_converged() {
  for _ in $(seq 1 40); do
    if curl -s "${A[@]}" "$B/nodes" 2>/dev/null | python3 -c "
import json,sys
try: ns=json.load(sys.stdin)
except Exception: sys.exit(1)
if not ns: sys.exit(1)
revs = {n.get('current_rev') for n in ns}
# One revision across the fleet, and every node reachable on it.
sys.exit(0 if len(revs) == 1 and None not in revs
         and all(n.get('reachable') for n in ns) else 1)" 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  return 1
}

# Wait until every node is reachable again.
wait_ready() {
  for _ in $(seq 1 25); do
    if curl -s "${A[@]}" "$B/nodes" 2>/dev/null | python3 -c "
import json,sys
try: ns=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if ns and all(n.get('reachable') for n in ns) else 1)" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
}


echo "── the engine ──"
chk "interface served"            200 "$(curl -s -o /dev/null -w '%{http_code}' http://$IP:8081/)"
chk "unauthenticated is refused"  401 "$(curl -s -o /dev/null -w '%{http_code}' $B/hosts)"
chk "token reads"                 200 "$(api /hosts)"

echo "── protection ──"
# These need a host whose WAF is in a blocking mode. The lab is a working
# installation and its hosts get changed by whoever is using it, so the
# suite puts second.example.com into prevent itself rather than assuming
# it was left that way — and says so when it had to.
PREV_PROFILE=$(curl -s "${A[@]}" "$B/hosts/2" | python3 -c "
import json,sys;print(json.load(sys.stdin).get('waf_profile_id') or 0)")
PREVENT_ID=$(curl -s "${A[@]}" "$B/waf-profiles" | python3 -c "
import json,sys
ps=json.load(sys.stdin)
# The first blocking profile at high confidence, by id.
c=[p for p in ps if p['mode']=='prevent' and p['min_confidence']=='high']
print(sorted(c, key=lambda p: p['id'])[0]['id'] if c else 0)")
if [ "$PREV_PROFILE" != "$PREVENT_ID" ] && [ "$PREVENT_ID" != "0" ]; then
  echo "   note: second.example.com was on profile $PREV_PROFILE; setting $PREVENT_ID to test blocking"
  curl -s -o /dev/null "${A[@]}" -H 'Content-Type: application/json' -X PATCH "$B/hosts/2" \
    --data-binary "{\"waf_profile_id\":$PREVENT_ID}" 2>/dev/null ||
  docker exec rpm-lab-db psql -U rpm -d rpm -q -c \
    "UPDATE proxy_host SET waf_profile_id=$PREVENT_ID WHERE id=2" >/dev/null 2>&1
  curl -s -o /dev/null "${A[@]}" -H 'Content-Type: application/json' -X POST "$B/apply" \
    --data-binary '{"message":"regress: blocking mode for the protection checks"}'
  sleep 8
fi
wait_ready 2>/dev/null || true
wait_converged 2>/dev/null || echo "   note: the fleet did not converge in 80s; protection checks may lag"
rg_first=""
for _ in $(seq 1 20); do
  rg_first=$(code second.example.com "/?other=$S" || true)
  if [ "$rg_first" = "403" ]; then break; fi
  sleep 1
done
chk "WAF blocks an attack"        403 "$rg_first"
chk "clean traffic passes"        200 "$(code second.example.com /)"
chk "per-host detect allows"      200 "$(code lb.example.net "/?zzz=$S")"
chk "preset exempts wp-admin"     200 "$(code lb.example.net "/wp-admin/post.php?x=$S")"
chk "exception exempts q"         200 "$(code second.example.com "/?q=$S")"

echo "── routing ──"
chk "redirect answers"            302 "$(code old.example.net /x)"
chk "unknown host -> default"     404 "$(code nope.invalid /)"

echo "── backend pools ──"
if have_pub; then
  # Weighted spread. Counted rather than asserted exactly: round robin is
  # deterministic in nginx but a retry on a slow backend can shift one.
  ab=$(for i in $(seq 1 12); do which_be; done | sort -u | wc -l | tr -d " ")
  chk "requests reach more than one backend" ok "$([ "$ab" -ge 2 ] && echo ok || echo "only-$ab")"

  # Affinity: one jar must land on exactly one backend.
  rm -f /tmp/rg_s1; for i in 1 2 3 4 5 6; do sess /tmp/rg_s1 >/dev/null; done
  n=$(for i in 1 2 3 4 5 6; do sess /tmp/rg_s1; done | sort -u | wc -l | tr -d " ")
  chk "a session keeps one backend"    1 "$n"

  # And different sessions must not all land on the same one, or
  # "affinity" is indistinguishable from "one backend is up".
  rm -f /tmp/rg_s2 /tmp/rg_s3 /tmp/rg_s4 /tmp/rg_s5 /tmp/rg_s6 /tmp/rg_s7 /tmp/rg_s8 /tmp/rg_s9 /tmp/rg_s10
  spread=$(for j in 2 3 4 5 6 7 8 9 10; do sess /tmp/rg_s$j; done | sort -u | wc -l | tr -d " ")
  chk "different sessions spread"      ok "$([ "$spread" -ge 2 ] && echo ok || echo "all-on-one")"

  chk "affinity cookie is issued"      1 "$(hdr set-cookie)"
else
  skip "backend pools" "the public name is not reachable"
fi

echo "── TLS ──"
if have_pub; then
  chk "certificate is trusted"       "0 200" "$(curl -s $RESOLVE -o /dev/null -w '%{ssl_verify_result} %{http_code}' --max-time 12 https://$PUB/)"
  chk "http redirects to https"      301 "$(curl -s $RESOLVE -o /dev/null -w '%{http_code}' --max-time 12 http://$PUB/)"
  # The one that a location-level add_header silently removes. See
  # ADR-017: this check exists because it happened.
  chk "HSTS survives on a real response" 1 "$(hdr strict-transport-security)"
  chk "request id is returned"       1 "$(hdr x-request-id)"
  chk "WAF blocks over TLS"          403 "$(pub "/?rg=$S")"
else
  skip "TLS" "the public name is not reachable"
fi

echo "── error pages ──"
# Styled, carrying the mark, rather than nginx's bare page.
#
# curl from the host, not wget from the other proxy: busybox wget throws
# the body away on a 404 even with --content-on-error, so the check read
# as a failure while the page was correct. The client was wrong, not the
# product -- worth the comment, because the obvious reading of a failing
# assertion here is that the page broke.
notfound=$(curl -s --max-time 8 -H "Host: nope.invalid" "http://127.0.0.1:${RPM_PROXY_PORT:-8080}/" || true)
chk "404 carries the logo"         1 "$(printf '%s' "$notfound" | grep -c 'svg class="mk"' || true)"
chk "404 is styled, not nginx's"   1 "$(printf '%s' "$notfound" | grep -c 'class="code">404' || true)"

echo "── custom snippets ──"
esc=$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/validate-snippet" \
  --data-binary '{"scope":"server","body":"} server { listen 9999; "}')
chk "a snippet cannot escape its block" 1 "$(printf '%s' "$esc" | grep -c 'did not open' || true)"
ok=$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/validate-snippet" \
  --data-binary '{"scope":"server","body":"add_header X-Regress ok always;"}')
chk "a valid snippet is accepted"       1 "$(printf '%s' "$ok" | grep -c '"ok":true' || true)"

echo "── the panel ──"
for p in /dashboard /nodes /capacity /protection /health-checks /events /events/daily \
         /certificates /access-lists /exceptions /waf-presets /waf-profiles \
         /redirects /streams /settings /geoip /crowdsec/status /crowdsec/decisions \
         /notifications /users /roles /audit /export /revisions \
         /cache-profiles /dns-providers /dns-providers/kinds /client-cas \
         /uptime /outages /unblock-requests /conflicts /about /usage.csv; do
  chk "GET $p" 200 "$(api $p)"
done

echo "── cache, shaping and mTLS ──"
# These three need a host whose settings get changed, so the suite builds
# its OWN and removes it afterwards rather than mutating the fixture.
# A trap does the removal: a check that dies halfway must not leave a
# half-configured host behind for the next run to trip over.
RG_HOST=""
cleanup_rg() {
  for h in "${RG_HOST:-}" "${RG_CACHE:-}"; do
    [ -n "$h" ] && curl -s "${A[@]}" -X DELETE "$B/hosts/$h" -o /dev/null 2>&1 || true
  done
  if [ -n "${RG_CA:-}" ] && [ -n "${RG_JAR:-}" ]; then
    curl -s -b "$RG_JAR" -H "X-RPM-CSRF: 1" \
      -X DELETE "$B/client-cas/$RG_CA" -o /dev/null 2>&1 || true
  fi
  # Each path named outright. The first version wrote
  # rm -rf "${RG_JAR:-/dev/null}", and when RG_JAR was unset that
  # DELETED /dev/null on the host -- it came back as a regular file, so
  # everything redirecting to it silently started appending to a growing
  # file instead of discarding. A default value is not a safe default
  # when the command is rm.
  rm -rf /tmp/rg_ca
  rm -f /tmp/rg_owner.jar
  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
    --data-binary '{"message":"regression cleanup"}' -o /dev/null 2>&1 || true
  # Wait until protection is proven again before leaving.
  #
  # That final apply is a RELOAD, and ADR-011 measured a window of up to
  # five seconds after one where attacks are proxied through with 200.
  # Exiting into that window meant a run started straight after this one
  # saw "WAF blocks an attack" fail -- not a regression, just this suite
  # leaving the lab in a state it would not accept itself.
  for _ in $(seq 1 20); do
    if curl -s "${A[@]}" "$B/nodes" 2>/dev/null \
       | python3 -c "
import json,sys
try: ns=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if ns and all(n.get('reachable') for n in ns) else 1)" 2>/dev/null; then
      break
    fi
    sleep 1
  done
}
trap cleanup_rg EXIT

CP=$(curl -s "${A[@]}" "$B/cache-profiles" | python3 -c "
import json,sys
c=json.load(sys.stdin); print(c[0]['id'] if c else '')" 2>/dev/null || true)

# TWO hosts, not one. The first version shaped and cached the same host,
# so the 1-request-a-second limit refused the very requests the cache
# check needed and the cache looked broken. Two controls on one fixture
# test each other rather than the product.
rmhost_named() { # domain — remove any host already holding this name
  curl -s "${A[@]}" "$B/hosts" | python3 -c "
import json,sys
for h in json.load(sys.stdin):
    if h['domains'] and h['domains'][0] == '$1': print(h['id'])" 2>/dev/null |
  while read -r hid; do
    [ -n "$hid" ] && curl -s "${A[@]}" -X DELETE "$B/hosts/$hid" -o /dev/null || true
  done
}
mkhost() { # domain, extra-json -> id
  rmhost_named "$1"
  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary "{
    \"domains\":[\"$1\"],\"scheme\":\"http\",\"listen_port\":80,
    \"backends\":[{\"host\":\"rpm-lab-echo\",\"port\":80}],\"enabled\":true${2:-}
  }" | python3 -c "import json,sys;print(json.load(sys.stdin).get('id',''))" 2>/dev/null || true
}
RG_HOST=$(mkhost regress-shape.test ',
  "traffic":{"enabled":true,"max_connections":0,"connections_per_ip":0,
             "rate_kbps":0,"burst_kb":0,"requests_per_second":1,
             "request_burst":0,"request_nodelay":true}')
RG_CACHE=$(mkhost regress-cache.test ",\"cache_profile_id\":${CP:-null}")

if [ -n "$RG_HOST" ]; then
  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
    --data-binary '{"message":"regression fixtures"}' -o /dev/null
  # Long enough for the reload window to close. ADR-011 measured the WAF
  # gap at up to 4.9s; measured again here, clean traffic is REFUSED for
  # about six seconds after a real change -- empty replies, not slow ones
  # -- so four seconds landed inside the window, curl returned 52, and
  # set -e killed the suite before the cache, shaping and mTLS sections
  # ran at all. Every run since has reported no failures because no
  # checks happened, which is the failure mode this file keeps warning
  # about and kept having.
  sleep 12
  # A blip here must fail THIS check, not the run. Without the guard an
  # empty reply exits the suite mid-section and the sections after it are
  # silently skipped.
  rgc() { curl -s -o /dev/null -w "%{http_code}" --max-time 8 \
          -H "Host: regress-shape.test" "http://127.0.0.1:${RPM_PROXY_PORT:-8080}$1" \
          || echo "000"; }
  # "|| true" on the grep, not decoration. Under pipefail a grep that
  # matches nothing returns 1, the command substitution fails, set -e
  # fires, and the suite stops dead -- which reads as "no failures"
  # rather than "no checks ran". That is exactly what happened.
  rgh() { curl -s -D- -o /dev/null --max-time 8 \
          -H "Host: regress-cache.test" "http://127.0.0.1:${RPM_PROXY_PORT:-8080}$1" \
          | { grep -i "^x-cache-status" || true; } | tr -d "\r" | awk "{print \$2}"; }

  # Rate limit: 1 request a second with no burst, so a quick second one
  # is refused -- and refused with 429, not nginx's 503.
  rgc / >/dev/null
  burst=$(for i in 1 2 3 4 5; do rgc /; done | sort | uniq -c | grep -c 429 || true)
  chk "a rate limit refuses with 429"   1 "$burst"

  if [ -n "$CP" ] && [ -n "$RG_CACHE" ]; then
    # Poll for the HIT rather than sleeping a guessed interval. The
    # reload is asynchronous, and a fixed sleep either flakes or wastes
    # time on every run forever.
    # An explicit if, not "test && break". Under set -e a && list whose
    # final command does not run exits the script, so the suite stopped
    # dead here and every later section silently never ran -- which read
    # as "no failures" rather than "no checks".
    hit=""
    for _ in $(seq 1 10); do
      rgc /x >/dev/null
      hit=$(rgh /x)
      if [ "$hit" = "HIT" ]; then break; fi
      sleep 1
    done
    chk "a second request is a cache HIT"  HIT "$hit"
    curl -s "${A[@]}" -H "Content-Type: application/json" \
      -X POST "$B/hosts/$RG_CACHE/purge" --data-binary '{"path":"/x"}' -o /dev/null
    # The exact path, not "/*". A wildcard purge is racy here: it
    # matched intermittently and the check failed about one run in
    # three, which is worse than no check -- a suite people learn to
    # re-run is a suite people stop believing.
    sleep 1
    chk "after a purge it is a MISS"       MISS "$(rgh /x)"
  else
    skip "cache purge" "no cache profile in this lab"
  fi
fi

# mTLS, against the public host, restored by the trap above.
#
# Needs a signed-in PERSON: uploading a client CA decides who may connect
# at all, which is policy.write, and an API token can never hold that --
# by design, not by omission. Set RPM_OWNER_EMAIL and RPM_OWNER_PASSWORD
# to include these checks; without them they skip and say why.
RG_JAR=/tmp/rg_owner.jar
owner_login() {
  [ -n "${RPM_OWNER_PASSWORD:-}" ] || return 1
  rm -f "$RG_JAR"
  curl -s -c "$RG_JAR" -H "Content-Type: application/json" -X POST "$B/auth/login" \
    --data-binary "{\"email\":\"${RPM_OWNER_EMAIL:-lab-fixture@rpm.invalid}\",
                    \"password\":\"$RPM_OWNER_PASSWORD\"}" -o /dev/null
  curl -s -b "$RG_JAR" -o /dev/null -w "%{http_code}" "$B/auth/me" | grep -q 200
}
if ! owner_login; then
  skip "mTLS" "set RPM_OWNER_PASSWORD to run these (a token cannot hold policy.write)"
elif have_pub; then
  mkdir -p /tmp/rg_ca && cd /tmp/rg_ca
  openssl req -x509 -newkey rsa:2048 -days 2 -nodes -keyout ca.key -out ca.pem \
    -subj "/CN=Regression CA" -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout c.key -out c.csr -subj "/CN=regress" 2>/dev/null
  openssl x509 -req -in c.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -out c.pem 2>/dev/null
  cd - >/dev/null
  # Remove the previous run's CA first. The name is unique, so a
  # leftover makes the POST fail and the whole section skip --
  # previously blaming permissions, which is not the cause.
  for old in $(curl -s -b "$RG_JAR" "$B/client-cas" | python3 -c "
import json,sys
try: print(' '.join(str(c['id']) for c in json.load(sys.stdin) if c.get('name') == 'regression CA'))
except Exception: pass" 2>/dev/null); do
    curl -s -b "$RG_JAR" -H "X-RPM-CSRF: 1" -X DELETE "$B/client-cas/$old" -o /dev/null
  done
  RG_RESP=$(curl -s -b "$RG_JAR" -H "Content-Type: application/json" -H "X-RPM-CSRF: 1" \
    -X POST "$B/client-cas" --data-binary "$(python3 -c "
import json;print(json.dumps({'name':'regression CA','cert_pem':open('/tmp/rg_ca/ca.pem').read()}))")")
  RG_CA=$(printf '%s' "$RG_RESP" | python3 -c "import json,sys;print(json.load(sys.stdin).get('id',''))" 2>/dev/null || true)
  if [ -n "$RG_CA" ]; then
    chk "a client CA is accepted"        ok "$([ -n "$RG_CA" ] && echo ok)"
    notca=$(curl -s -b "$RG_JAR" -H "Content-Type: application/json" -H "X-RPM-CSRF: 1" \
      -X POST "$B/client-cas" --data-binary "$(python3 -c "
import json;print(json.dumps({'name':'not a ca','cert_pem':open('/tmp/rg_ca/c.pem').read()}))")")
    chk "a non-CA certificate is refused" 1 \
      "$(printf '%s' "$notca" | grep -c 'not a certificate authority' || true)"
  else
    skip "mTLS" "client CA refused: $(printf '%s' "$RG_RESP" | head -c 80)"
  fi
else
  skip "mTLS" "the public host is not in this fleet"
fi

echo "── apply, as a reviewed action ──"
# Nothing outstanding: the plan must say so, and an apply must not invent
# a revision. Pressing Apply with nothing pending used to produce one,
# plus a reload on every node -- and a reload costs a window where the
# WAF has not finished loading.
curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
  --data-binary '{"message":"regression settle"}' -o /dev/null
for _ in $(seq 1 20); do
  if curl -s "${A[@]}" "$B/nodes" 2>/dev/null | python3 -c "
import json,sys
try: ns=json.load(sys.stdin)
except Exception: sys.exit(1)
sys.exit(0 if ns and all(n.get('reachable') for n in ns) else 1)" 2>/dev/null; then break; fi
  sleep 1
done
chk "with nothing changed, nothing is pending" false \
  "$(curl -s "${A[@]}" "$B/apply/plan" | python3 -c "import json,sys;print(str(json.load(sys.stdin)['pending']).lower())")"
before_rev=$(curl -s "${A[@]}" "$B/revisions" | python3 -c "import json,sys;print(json.load(sys.stdin)[0]['id'])")
chk "an empty apply is skipped"        true \
  "$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
     --data-binary '{}' | python3 -c "import json,sys;print(str(json.load(sys.stdin).get('skipped',False)).lower())")"
chk "and no revision was created"      "$before_rev" \
  "$(curl -s "${A[@]}" "$B/revisions" | python3 -c "import json,sys;print(json.load(sys.stdin)[0]['id'])")"
chk "the revision log has no duplicates" 0 \
  "$(curl -s "${A[@]}" "$B/revisions" | python3 -c "
import json,sys
ids=[r['id'] for r in json.load(sys.stdin)]; print(len(ids)-len(set(ids)))")"
chk "each revision carries its per-node log" ok \
  "$(curl -s "${A[@]}" "$B/revisions" | python3 -c "
import json,sys
rs=[r for r in json.load(sys.stdin) if r['state']=='live']
print('ok' if rs and all(r.get('nodes') for r in rs[:3]) else 'missing')")"

echo "── protection cannot be dropped by omission ──"
# A PUT that simply does not mention waf_profile_id used to detach it,
# answer 200, and leave the site serving attacks from the next apply --
# with the panel still green. Found by doing it accidentally.
BEFORE_PUT=$(curl -s "${A[@]}" "$B/hosts/2" | python3 -c "
import json,sys;print(json.load(sys.stdin).get('waf_profile_id') or 0)")
guard=$(curl -s "${A[@]}" -H "Content-Type: application/json" -X PUT "$B/hosts/2" \
  --data-binary '{"domains":["second.example.com"],"scheme":"http","listen_port":80,
                  "backends":[{"host":"rpm-lab-echo","port":80}],"enabled":true}')
chk "an update may not silently unprotect" 1 \
  "$(printf '%s' "$guard" | grep -c 'leave second.example.com unprotected' || true)"
chk "the host kept its profile"        "$BEFORE_PUT" \
  "$(curl -s "${A[@]}" "$B/hosts/2" | python3 -c "
import json,sys;print(json.load(sys.stdin).get('waf_profile_id') or 0)")"

echo "── per-path routing ──"
# proxy_host_location existed from migration 0002 and nothing read it --
# table, model type and template block all dead. Now that a path routes
# to its own pool, these keep it that way.
RG_PATHS=$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary '{
  "domains":["regress-paths.test"],"scheme":"http","listen_port":80,
  "backends":[{"host":"web-a","port":80}],"enabled":true,
  "locations":[
    {"path":"/api","backends":[{"host":"web-b","port":80},{"host":"web-c","port":80}]},
    {"path":"/health","match_type":"exact","backends":[{"host":"web-c","port":9099}]}
  ]}' | python3 -c "import json,sys;print(json.load(sys.stdin).get('id',''))" 2>/dev/null || true)
if [ -n "$RG_PATHS" ]; then
  chk "routes survive a round trip"   2 \
    "$(curl -s "${A[@]}" "$B/hosts/$RG_PATHS" | python3 -c "
import json,sys;print(len(json.load(sys.stdin).get('locations',[])))")"
  # A route with no backend, and one that collides with the site's own
  # location, are both refused rather than rendered into a broken file.
  chk "a route needs a backend"       1 \
    "$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary '{
       "domains":["regress-bad1.test"],"scheme":"http","listen_port":80,
       "backends":[{"host":"web-a","port":80}],"enabled":true,
       "locations":[{"path":"/x","backends":[]}]}' | grep -c "has no backend" || true)"
  chk "a route may not claim /"       1 \
    "$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary '{
       "domains":["regress-bad2.test"],"scheme":"http","listen_port":80,
       "backends":[{"host":"web-a","port":80}],"enabled":true,
       "locations":[{"path":"/","backends":[{"host":"web-b","port":80}]}]}' \
       | grep -c "site.s own location" || true)"
  chk "two routes may not collide"    1 \
    "$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary '{
       "domains":["regress-bad3.test"],"scheme":"http","listen_port":80,
       "backends":[{"host":"web-a","port":80}],"enabled":true,
       "locations":[{"path":"/a","backends":[{"host":"web-b","port":80}]},
                    {"path":"/a","backends":[{"host":"web-c","port":80}]}]}' \
       | grep -c "both claim" || true)"
  chk "a regex route cannot escape"   1 \
    "$(curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/hosts" --data-binary '{
       "domains":["regress-bad4.test"],"scheme":"http","listen_port":80,
       "backends":[{"host":"web-a","port":80}],"enabled":true,
       "locations":[{"path":"^/x; } location /stolen {","match_type":"regex",
                     "backends":[{"host":"web-b","port":80}]}]}' \
       | grep -c "may not contain" || true)"

  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
    --data-binary '{"message":"regression routes"}' -o /dev/null
  sleep 6
  rp() { curl -s -o /dev/null -w "%{http_code}" --max-time 8 \
         -H "Host: regress-paths.test" "http://127.0.0.1:${RPM_PROXY_PORT:-8080}$1"; }
  # The backends are static sites with no /api, so a 404 FROM THEM is
  # proof the request arrived. A 502 would mean it never did.
  chk "/ reaches the site pool"       200 "$(rp /)"
  chk "/api reaches its own pool"     404 "$(rp /api/probe)"
  # /health is routed to a port nothing listens on, so 502 means the
  # exact route matched and 404 means the request fell through to the
  # site pool. Without that difference both answers would be 404 and
  # the check would pass whatever the matching did.
  chk "an exact route matches exactly" 502 "$(rp /health)"
  chk "and does not catch a prefix"   404 "$(rp /healthz)"
  curl -s "${A[@]}" -X DELETE "$B/hosts/$RG_PATHS" -o /dev/null
  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
    --data-binary '{"message":"regression routes cleanup"}' -o /dev/null
fi

echo "── importing from NginxProxyManager ──"
# A dump in the shape `sqlite3 database.sqlite .dump` produces: INSERT
# with no column list, soft-deleted rows still present, domains as a
# JSON array, and a semicolon inside advanced_config.
cat > /tmp/rg_npm.sql <<'NPMSQL'
CREATE TABLE access_list (id INTEGER PRIMARY KEY, is_deleted INTEGER, name TEXT, satisfy_any INTEGER, pass_auth INTEGER);
INSERT INTO access_list VALUES (1,0,'rg imported list',1,0);
CREATE TABLE access_list_client (id INTEGER PRIMARY KEY, is_deleted INTEGER, access_list_id INTEGER, address TEXT, directive TEXT);
INSERT INTO access_list_client VALUES (1,0,1,'10.0.0.0/8','allow');
CREATE TABLE proxy_host (id INTEGER PRIMARY KEY, is_deleted INTEGER, domain_names TEXT, forward_scheme TEXT, forward_host TEXT, forward_port INTEGER, access_list_id INTEGER, ssl_forced INTEGER, hsts_enabled INTEGER, http2_support INTEGER, block_exploits INTEGER, caching_enabled INTEGER, allow_websocket_upgrade INTEGER, enabled INTEGER, advanced_config TEXT, locations TEXT);
INSERT INTO proxy_host VALUES (1,0,'["rg-imported.test"]','http','web-a',80,1,0,0,1,1,0,1,1,'proxy_read_timeout 90;','[{"path":"/v2","forward_scheme":"http","forward_host":"web-b","forward_port":80,"advanced_config":""}]');
INSERT INTO proxy_host VALUES (2,0,'["rg-forced.test"]','http','web-a',80,NULL,1,1,1,0,0,1,1,'','[]');
INSERT INTO proxy_host VALUES (3,1,'["rg-deleted.test"]','http','web-a',80,NULL,0,0,0,0,0,0,1,'','[]');
CREATE TABLE certificate (id INTEGER PRIMARY KEY, is_deleted INTEGER, nice_name TEXT);
INSERT INTO certificate VALUES (1,0,'rg-forced.test');
NPMSQL
plan=$(curl -s "${A[@]}" -X POST "$B/import/npm/plan" --data-binary @/tmp/rg_npm.sql)
chk "a dump without column lists parses" 2 \
  "$(printf '%s' "$plan" | python3 -c "import json,sys;print(json.load(sys.stdin)['counts']['hosts'])" 2>/dev/null || echo 0)"
chk "a soft-deleted host is not raised"  0 \
  "$(printf '%s' "$plan" | grep -c 'rg-deleted' || true)"
chk "a semicolon in advanced_config survives" 1 \
  "$(printf '%s' "$plan" | grep -c 'proxy_read_timeout 90;' || true)"
chk "NPM per-path routes come across"    1 \
  "$(printf '%s' "$plan" | python3 -c "
import json,sys
hs=json.load(sys.stdin)['result']['hosts']
print(sum(len(h['locations']) for h in hs))" 2>/dev/null || echo 0)"
chk "a certificate is reported, not silently dropped" 1 \
  "$(printf '%s' "$plan" | grep -c 'private keys live on' || true)"
chk "the plan writes nothing"            0 \
  "$(curl -s "${A[@]}" "$B/hosts" | grep -c 'rg-imported.test' || true)"

applied=$(curl -s "${A[@]}" -X POST "$B/import/npm/apply" --data-binary @/tmp/rg_npm.sql)
chk "apply creates the hosts"            2 \
  "$(printf '%s' "$applied" | python3 -c "import json,sys;print(json.load(sys.stdin)['hosts_created'])" 2>/dev/null || echo 0)"
# A host whose certificate cannot come across is imported with force SSL
# OFF and the fact stated -- losing the host over a flag is worse, and
# "imported" must never quietly mean "imported less secure".
chk "a lost certificate is announced, not hidden" 1 \
  "$(printf '%s' "$applied" | grep -c 'force SSL and HSTS were turned OFF' || true)"
chk "a second import creates nothing"    0 \
  "$(curl -s "${A[@]}" -X POST "$B/import/npm/apply" --data-binary @/tmp/rg_npm.sql \
     | python3 -c "import json,sys;print(json.load(sys.stdin)['hosts_created'])" 2>/dev/null || echo 1)"

for d in rg-imported.test rg-forced.test; do
  hid=$(curl -s "${A[@]}" "$B/hosts" | python3 -c "
import json,sys
for h in json.load(sys.stdin):
    if h['domains'][0]=='$d': print(h['id'])" 2>/dev/null || true)
  [ -n "$hid" ] && curl -s "${A[@]}" -X DELETE "$B/hosts/$hid" -o /dev/null || true
done
lid=$(curl -s "${A[@]}" "$B/access-lists" | python3 -c "
import json,sys
for l in json.load(sys.stdin):
    if l['name']=='rg imported list': print(l['id'])" 2>/dev/null || true)
[ -n "$lid" ] && curl -s "${A[@]}" -X DELETE "$B/access-lists/$lid" -o /dev/null || true
rm -f /tmp/rg_npm.sql

echo "── metrics kept over time ──"
# Node resource use and per-host cache and latency were reported live
# and thrown away. "CPU is at 60%" is not actionable without yesterday.
chk "node history is recorded"      ok \
  "$(curl -s "${A[@]}" "$B/nodes/1/history?hours=24" | python3 -c "
import json,sys
pts=json.load(sys.stdin); print('ok' if len(pts)>0 else 'empty')" 2>/dev/null || echo err)"
chk "a sample carries real memory"  ok \
  "$(curl -s "${A[@]}" "$B/nodes/1/history?hours=24" | python3 -c "
import json,sys
pts=json.load(sys.stdin)
print('ok' if pts and pts[-1]['mem_total_mb']>0 else 'zero')" 2>/dev/null || echo err)"
chk "the perf series answers"       200 "$(api '/perf?hours=24')"
# Percentiles are interpolated from buckets; the ordering must hold
# whatever the data, or the interpolation is wrong rather than coarse.
chk "p50 never exceeds p95"         ok \
  "$(curl -s "${A[@]}" "$B/perf?hours=48" | python3 -c "
import json,sys
rows=json.load(sys.stdin)
bad=[r for r in rows if r['p50_ms_approx']>r['p95_ms_approx'] or r['p95_ms_approx']>r['p99_ms_approx']]
print('ok' if not bad else f'{len(bad)} inverted')" 2>/dev/null || echo err)"
chk "a hit ratio stays within 0..1" ok \
  "$(curl -s "${A[@]}" "$B/perf?hours=48" | python3 -c "
import json,sys
rows=json.load(sys.stdin)
bad=[r for r in rows if r['hit_ratio']<0 or r['hit_ratio']>1]
print('ok' if not bad else f'{len(bad)} out of range')" 2>/dev/null || echo err)"

# Wait for the fleet to settle before testing anything the WAF does.
#
# Sections above this one apply, and an apply is a reload: ADR-011
# measured a window of up to five seconds afterwards where attacks are
# proxied through with 200. These checks used to pass because they ran
# before any of those sections existed. They are not flaky; they were
# reading a documented transient and calling it a regression.
wait_ready

echo "── the WAF refusal page ──"
# The attachment writes a 274 KB vendor page from inside its own
# module, where error_page cannot reach it. A pair of njs filters
# replaces it. Both halves matter: the body filter alone left the
# original Content-Length in the headers, which is malformed HTTP.
blk_h=""
for _ in $(seq 1 25); do
  blk_h=$(curl -s -D- -o /tmp/rg_blk --max-time 8 \
    -H "Host: second.example.com" "http://127.0.0.1:${RPM_PROXY_PORT:-8080}/?x=<script>alert(1)</script>")
  if printf '%s' "$blk_h" | grep -q "403 Forbidden"; then break; fi
  sleep 1
done
chk "a WAF block is still a 403"     1 "$(printf '%s' "$blk_h" | grep -c '403 Forbidden' || true)"
chk "it is our page, not the vendor's" 1 "$(grep -c 'That request was refused' /tmp/rg_blk || true)"
chk "the vendor page is gone"        ok \
  "$([ "$(wc -c < /tmp/rg_blk)" -lt 8000 ] && echo ok || echo "$(wc -c < /tmp/rg_blk) bytes")"
# Declared length must equal what was sent, or a strict client waits
# for bytes that never come. Measured: curl reported a transfer error
# before the header filter was added.
chk "content-length matches the body" ok \
  "$(dl=$(printf '%s' "$blk_h" | grep -i '^content-length' | tr -d '\r' | awk '{print $2}'); \
     ac=$(wc -c < /tmp/rg_blk); [ "$dl" = "$ac" ] && echo ok || echo "says $dl, sent $ac")"
chk "the event reference survives"   1 "$(grep -c 'reference: [0-9a-f]' /tmp/rg_blk || true)"
chk "a refusal is never cached"      1 "$(printf '%s' "$blk_h" | grep -ci 'cache-control: no-store' || true)"
chk "normal traffic is untouched"    200 "$(code second.example.com /)"
rm -f /tmp/rg_blk

echo "── a host's own history ──"
# Built from the audit log. The first version used one placeholder as
# both text and bigint, which pgx typed from its first use and then
# refused as "bigint = text" -- a 500 on every call.
chk "a host reports its history"   200 "$(api /hosts/2/history)"
chk "the entries carry an actor"   ok \
  "$(curl -s "${A[@]}" "$B/hosts/2/history?limit=5" | python3 -c "
import json,sys
ev=json.load(sys.stdin)
print('ok' if ev and all(e.get('actor') and e.get('at') and e.get('kind') for e in ev) else 'incomplete')" 2>/dev/null || echo err)"
chk "an unknown host is empty, not an error" "[]" \
  "$(curl -s "${A[@]}" "$B/hosts/999999/history")"

echo "── the request path ──"
# The order is the product's own claim about itself: reputation before
# the WAF, the WAF before the cache. If the render order ever changes
# and this does not, the diagram becomes a lie told confidently.
flow=$(curl -s "${A[@]}" "$B/hosts/10/flow")
chk "a host describes its request path" 200 "$(api /hosts/10/flow)"
chk "the stages are in render order"   ok \
  "$(printf '%s' "$flow" | python3 -c "
import json,sys
want = ['internet','tls','mtls','crowdsec','geo','maint','access','shaping','waf','cache','pool']
got = [s['id'] for s in json.load(sys.stdin)['stages']]
print('ok' if got == want else f'{got}')" 2>/dev/null || echo err)"
chk "reputation comes before inspection" ok \
  "$(printf '%s' "$flow" | python3 -c "
import json,sys
ids=[s['id'] for s in json.load(sys.stdin)['stages']]
print('ok' if ids.index('crowdsec') < ids.index('waf') else 'OUT OF ORDER')" 2>/dev/null || echo err)"
chk "inspection comes before the cache" ok \
  "$(printf '%s' "$flow" | python3 -c "
import json,sys
ids=[s['id'] for s in json.load(sys.stdin)['stages']]
print('ok' if ids.index('waf') < ids.index('cache') else 'OUT OF ORDER')" 2>/dev/null || echo err)"
# Derived, not a constant. This asserted 3 because host 10 happened to
# have three backends; the day it was repointed at one, the suite
# reported a diagram bug that did not exist. What matters is that the
# diagram lists every backend the host actually has, whatever that is.
want_be=$(curl -s "${A[@]}" "$B/hosts/10" | python3 -c "
import json,sys;print(len(json.load(sys.stdin).get('backends') or []))" 2>/dev/null || echo 0)
chk "every backend is listed"          "$want_be" \
  "$(printf '%s' "$flow" | python3 -c "import json,sys;print(len(json.load(sys.stdin)['backends']))" 2>/dev/null || echo err)"

# The proxies answering for the name. The diagram drew the path for a
# while without ever saying whose path it was.
chk "the proxies serving it are listed" ok \
  "$(printf '%s' "$flow" | python3 -c "
import json,sys
f=json.load(sys.stdin).get('frontends') or []
print('ok' if f and all('label' in x and 'state' in x for x in f) else f'{f}')" 2>/dev/null || echo err)"

# An arrangement of the diagram is presentation, shared by everyone
# who can see the site. It must survive a round trip, stay scoped to
# its own host, and leave nothing behind when cleared.
lay() { curl -s "${A[@]}" "$B/hosts/$1/flow/layout" | python3 -c \
  "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo err; }
# The lab is somewhere people actually work, so a diagram may
# already be arranged. Keep whatever is there, prove the round trip
# on top of it, and put it back.
keep10=$(curl -s "${A[@]}" "$B/hosts/10/flow/layout" | python3 -c \
  "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo '{}')
keep2=$(curl -s "${A[@]}" "$B/hosts/2/flow/layout" | python3 -c \
  "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo '{}')

chk "an arrangement is stored"         204 \
  "$(mut PUT /hosts/10/flow/layout '{"nodes":{"stage:tls":[120,40]}}')"
chk "and comes back as it went in"     '{"stage:tls": [120, 40]}' \
  "$(curl -s "${A[@]}" "$B/hosts/10/flow/layout" | python3 -c \
     "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo err)"
chk "another host is untouched by it"  "$keep2" \
  "$(curl -s "${A[@]}" "$B/hosts/2/flow/layout" | python3 -c \
     "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo err)"
chk "something far too large is refused" 400 \
  "$(mut PUT /hosts/10/flow/layout \
     "{\"nodes\":{\"x\":[$(python3 -c 'print(",".join(["1"]*9000))')]}}")"
chk "clearing it leaves nothing"       204 "$(mut PUT /hosts/10/flow/layout '{"nodes":{}}')"
chk "and it is gone"                   "{}" \
  "$(curl -s "${A[@]}" "$B/hosts/10/flow/layout" | python3 -c \
     "import json,sys;print(json.dumps(json.load(sys.stdin)['nodes']))" 2>/dev/null || echo err)"
chk "a layout for no such host is refused" 404 \
  "$(mut PUT /hosts/999999/flow/layout '{"nodes":{"a":[1,2]}}')"
# Hand back the arrangement the suite found.
[ "$keep10" = "{}" ] || mut PUT /hosts/10/flow/layout "{\"nodes\":$keep10}" >/dev/null


echo "── statistics ──"
chk "the statistics endpoint answers" 200 "$(api /stats)"
chk "it covers all four objects"      ok \
  "$(curl -s "${A[@]}" "$B/stats" | python3 -c "
import json,sys
d=json.load(sys.stdin)
need=('sites','certificates','backends','caches')
print('ok' if all(k in d for k in need) else 'missing')" 2>/dev/null || echo err)"
chk "backends are grouped by address"  ok \
  "$(curl -s "${A[@]}" "$B/stats" | python3 -c "
import json,sys
b=json.load(sys.stdin)['backends']
addrs=[x['address'] for x in b]
print('ok' if b and len(addrs)==len(set(addrs)) else 'duplicated')" 2>/dev/null || echo err)"

echo "── passkey sign-in is offered only when it can work ──"
# WebAuthn needs a secure context, and a prompt with nothing enrolled
# can only fail. Either missing and the button must not appear, or the
# product looks broken rather than the feature unused.
chk "not offered over plain http"  false \
  "$(curl -s "$B/auth/state" | python3 -c "
import json,sys;print(str(json.load(sys.stdin).get('passkey_offered')).lower())")"
chk "http is reported as not secure" false \
  "$(curl -s "$B/auth/state" | python3 -c "
import json,sys;print(str(json.load(sys.stdin).get('passkey_secure')).lower())")"
chk "https is reported as secure"   true \
  "$(curl -s -H "X-Forwarded-Proto: https" "$B/auth/state" | python3 -c "
import json,sys;print(str(json.load(sys.stdin).get('passkey_secure')).lower())")"
chk "with nobody enrolled, still not offered" false \
  "$(curl -s -H "X-Forwarded-Proto: https" "$B/auth/state" | python3 -c "
import json,sys;print(str(json.load(sys.stdin).get('passkey_offered')).lower())")"

echo "── presets are managed from one place ──"
usedby() { # preset key, domain -> 1 if listed
  curl -s "${A[@]}" "$B/waf-presets" | python3 -c '
import json,sys
k,d = sys.argv[1], sys.argv[2]
print(sum(1 for p in json.load(sys.stdin)
          if p["key"] == k and any(h["domain"] == d for h in p["hosts"])))' "$1" "$2"
}
PH=$(mkhost preset-probe.example.net)
chk "switching a preset on"            200 "$(mut POST "/waf-presets/wordpress/hosts/$PH" '{"enabled":true}')"
chk "the preset reports the site"      1   "$(usedby wordpress preset-probe.example.net)"
chk "an unknown preset is refused"     400 "$(mut POST "/waf-presets/not-a-preset/hosts/$PH" '{"enabled":true}')"
chk "switching it off"                 200 "$(mut POST "/waf-presets/wordpress/hosts/$PH" '{"enabled":false}')"
chk "the site is no longer listed"     0   "$(usedby wordpress preset-probe.example.net)"
rmhost_named preset-probe.example.net

echo "── a certificate can be renamed ──"
CID=$(curl -s "${A[@]}" "$B/certificates" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d[0]["id"] if d else 0)')
if [ "$CID" != "0" ]; then
  WAS=$(curl -s "${A[@]}" "$B/certificates" | python3 -c '
import json,sys
print([c["nice_name"] for c in json.load(sys.stdin) if c["id"]==int(sys.argv[1])][0])' "$CID")
  chk "renaming is accepted" 200 "$(mut PATCH "/certificates/$CID" '{"nice_name":"regress-renamed"}')"
  chk "the new name is stored" "regress-renamed" "$(curl -s "${A[@]}" "$B/certificates" | python3 -c '
import json,sys
print([c["nice_name"] for c in json.load(sys.stdin) if c["id"]==int(sys.argv[1])][0])' "$CID")"
  mut PATCH "/certificates/$CID" "{\"nice_name\":\"$WAS\"}" >/dev/null
  chk "the old name is restored" "$WAS" "$(curl -s "${A[@]}" "$B/certificates" | python3 -c '
import json,sys
print([c["nice_name"] for c in json.load(sys.stdin) if c["id"]==int(sys.argv[1])][0])' "$CID")"
fi

echo "── crowdsec sources are reported with counts ──"
chk "every source carries a count" 1 \
  "$(curl -s "${A[@]}" "$B/crowdsec/lists" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(1 if d.get("origins") and all(isinstance(o.get("count"), int) for o in d["origins"]) else 0)')"

echo "── what the inspection engine is actually asked ──"
# Everything here was a bug once, and each one scored real visitors.
#
# The engine rebuilds the request from the protocol's own headers. Miss
# one and it judges a request nobody sent: no X-Crowdsec-Appsec-User-Agent
# and every request matches experimental-no-user-agent; a stripped body
# with the Content-Length header removed and every POST matches CRS
# 920180 "POST without Content-Length". Both accumulate anomaly score
# against a client that did nothing wrong, until a scenario bans it --
# the proxy manufacturing the false positive it exists to prevent.
#
# So this asserts the quiet case: ordinary traffic, zero alerts. It is
# the only check here that would have caught either bug.
RG_CSC=rpm-lab-crowdsec
if docker exec $RG_CSC true 2>/dev/null && [ -n "$(docker exec $RG_CSC sh -c 'ls /etc/crowdsec/acquis.d/appsec.yaml 2>/dev/null')" ]; then
  RG_AH=appsec-test.example.com
  RG_AH_ID=$(curl -s "${A[@]}" "$B/hosts" | python3 -c '
import json,sys
for h in json.load(sys.stdin):
    if "appsec-test.example.com" in (h.get("domains") or []): print(h["id"]); break')
  RG_PX=$(docker inspect rpm-lab-proxy --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' 2>/dev/null)

  cs_alerts() { docker exec $RG_CSC sh -c 'cscli alerts list -l 40 2>/dev/null' \
                  | awk -F'|' '/^\| *[0-9]+ *\|/ {gsub(/ /,"",$2); print $2}'; }
  # Differenced, never deleted. Clearing the engine's alerts also
  # clears the community list this suite checks earlier, so a run that
  # tidied up after itself made the NEXT run fail on a count that was
  # fine. Compare the ids before and after instead.
  cs_new()    { comm -13 /tmp/rg_cs_before /tmp/rg_cs_after 2>/dev/null; }
  cs_mark()   { cs_alerts | sort > /tmp/rg_cs_before; }
  cs_after()  { cs_alerts | sort > /tmp/rg_cs_after; }
  # How many of the NEW alerts matched a given rule.
  cs_rule()   { local n=0; for i in $(cs_new); do
                  docker exec $RG_CSC sh -c "cscli alerts inspect $i -d 2>/dev/null" \
                    | grep -q "native_rule:$1" && n=$((n+1)); done; echo $n; }
  post() { for i in $(seq 1 "$1"); do
             curl -s -o /dev/null -A 'Mozilla/5.0 (Macintosh)' -X POST -H "Host: $RG_AH" \
               -H 'Content-Type: application/x-www-form-urlencoded' --data "$2" \
               "http://$RG_PX$3"; done; }

  # Make the host inspected first, rather than hoping it still is.
  # This read whatever state the lab happened to be in, so anyone who
  # switched that host off -- including me, reproducing a bug -- turned
  # the check red for a reason that had nothing to do with the code.
  # A test that depends on fixture state it does not set is a test that
  # reports on the last person to touch the panel.
  curl -s "${A[@]}" -H "Content-Type: application/json" -X PUT \
    "$B/hosts/$RG_AH_ID" --data-binary "$(curl -s "${A[@]}" "$B/hosts/$RG_AH_ID" | python3 -c '
import json,sys
h=json.load(sys.stdin)
keep=["domains","scheme","listen_port","enabled","backends","locations","certificate_id","access_list_id","crowdsec_enabled","cs_skip_paths","ssl_forced","http2_support","hsts_enabled","hsts_subdomains","websockets","block_exploits","client_max_body_size","advanced_config","country_mode","countries","cache_profile_id","balance_method","keepalive","max_fails","fail_timeout_s","waf_presets","min_confidence_override"]
o={k:h[k] for k in keep if k in h}
o["waf_profile_id"]=None; o["cs_appsec_enabled"]=True; o["allow_unprotected"]=True
print(json.dumps(o))')" -o /dev/null
  curl -s "${A[@]}" -H "Content-Type: application/json" -X POST "$B/apply" \
    --data-binary '{"message":"appsec check setup"}' -o /dev/null
  sleep 6

  cs_mark
  post 15 'comment=hello+there' /api/comments
  sleep 12
  cs_after
  chk "ordinary traffic raises nothing"  0 "$(cs_new | wc -w | tr -d ' ')"

  # And the engine must still see an attack that is only in the body.
  # auth_request cannot carry one, so this passes only while the
  # mirror does: it is the regression test for the body path.
  cs_mark
  post 14 'comment=1%27+OR+%271%27%3D%271+UNION+SELECT+password+FROM+users--' /api/other
  sleep 13
  cs_after
  chk "a body-only attack is seen"       ok "$([ "$(cs_rule 942100)" -gt 0 ] && echo ok || echo missed)"
  rm -f /tmp/rg_cs_before /tmp/rg_cs_after
else
  skip "the inspection engine" "no appsec acquisition on this lab"
fi

echo "── the status bar can answer ──"
for k in db crowdsec waf; do
  chk "system health reports $k" 1 \
    "$(curl -s "${A[@]}" "$B/health/system" | python3 -c '
import json,sys
print(1 if sys.argv[1] in json.load(sys.stdin) else 0)' "$k")"
done

echo "── blocklists are the operator's own ──"
chk "a file:// url is refused"  400 "$(mut POST /blocklists \
  '{"name":"rg-bad","url":"file:///etc/passwd","enabled":true,"refresh_hours":12,"ttl_hours":36}')"
chk "entries outlasting nothing is refused" 400 "$(mut POST /blocklists \
  '{"name":"rg-bad2","url":"https://x.test/a.txt","enabled":true,"refresh_hours":12,"ttl_hours":6}')"
chk "a sane source is accepted" 200 "$(mut POST /blocklists \
  '{"name":"rg-list","url":"https://x.test/a.txt","enabled":true,"refresh_hours":12,"ttl_hours":36}')"
RGB=$(curl -s "${A[@]}" "$B/blocklists" | python3 -c '
import json,sys
print(next((b["id"] for b in json.load(sys.stdin) if b["name"]=="rg-list"), 0))')
[ "$RGB" != "0" ] && curl -s "${A[@]}" -X DELETE "$B/blocklists/$RGB" -o /dev/null
chk "it can be removed" 0 "$(curl -s "${A[@]}" "$B/blocklists" | python3 -c '
import json,sys
print(sum(1 for b in json.load(sys.stdin) if b["name"]=="rg-list"))')"

echo "── events name the proxy that saw them ──"
chk "no event is left unattributed" 0 \
  "$(curl -s "${A[@]}" "$B/appsec-agents" | python3 -c '
import json,sys
print(sum(1 for a in json.load(sys.stdin) if a.get("node_id") is None and a["events"] > 0))')"

echo "── alerts have somewhere to go ──"
chk "every alert kind is offered" ok \
  "$(curl -s "${A[@]}" "$B/alerts/kinds" | python3 -c '
import json,sys
want = {"certificate.expiring", "node.unreachable", "node.drifted",
        "backend.down", "unblock.requested", "host.attack_rate"}
got = {a["kind"] for a in json.load(sys.stdin)}
print("ok" if want <= got else "missing " + ",".join(sorted(want - got)))')"
chk "a relay needs a from address" 400 "$(mut PUT /alerts/smtp \
  '{"host":"x.test","port":587,"from_addr":"","security":"starttls"}')"
chk "security must be one we speak" 400 "$(mut PUT /alerts/smtp \
  '{"host":"x.test","port":587,"from_addr":"a@b.c","security":"plaintext"}')"
chk "a sane relay is accepted" 200 "$(mut PUT /alerts/smtp \
  '{"host":"smtp.rg.test","port":587,"username":"rg","password":"rg-secret","from_addr":"rg@rg.test","security":"starttls","skip_verify":false,"helo":""}')"
chk "the password never comes back" 0 \
  "$(curl -s "${A[@]}" "$B/alerts/smtp" | grep -c 'rg-secret')"
chk "but it is known to be set" "True" \
  "$(curl -s "${A[@]}" "$B/alerts/smtp" | python3 -c 'import json,sys;print(json.load(sys.stdin)["has_password"])')"
chk "re-saving without it keeps it" "True" \
  "$(mut PUT /alerts/smtp '{"host":"smtp.rg.test","port":2525,"username":"rg","from_addr":"rg@rg.test","security":"starttls"}' >/dev/null;
     curl -s "${A[@]}" "$B/alerts/smtp" | python3 -c 'import json,sys;print(json.load(sys.stdin)["has_password"])')"

echo "── telegram is a destination ──"
chk "a chat name is refused"  400 "$(mut POST /notifications \
  '{"name":"rg-tg-bad","kind":"telegram","target":"@somechat","secret":"1:AAA","enabled":true,"events":[]}')"
chk "no bot token is refused" 400 "$(mut POST /notifications \
  '{"name":"rg-tg-bad2","kind":"telegram","target":"-100999","enabled":true,"events":[]}')"
chk "a numeric chat is accepted" 200 "$(mut POST /notifications \
  '{"name":"rg-tg","kind":"telegram","target":"-100999","secret":"1:RG-TOKEN","enabled":true,"events":["node.unreachable"]}')"
chk "the bot token never comes back" 0 \
  "$(curl -s "${A[@]}" "$B/notifications" | grep -c 'RG-TOKEN')"
RGT=$(curl -s "${A[@]}" "$B/notifications" | python3 -c '
import json,sys
print(next((t["id"] for t in json.load(sys.stdin) if t["name"]=="rg-tg"), 0))')
[ "$RGT" != "0" ] && curl -s "${A[@]}" -X DELETE "$B/notifications/$RGT" -o /dev/null
mut PUT /alerts/smtp '{"host":"","port":587,"username":"","from_addr":"","security":"starttls","clear_password":true}' >/dev/null

echo "── the country database has two sources ──"
chk "both sources are described" 1 \
  "$(curl -s "${A[@]}" "$B/geoip/providers" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(1 if "crowdsec" in d and d.get("attribution","").startswith("This product includes GeoLite2") else 0)')"
chk "a bogus source is refused" 400 "$(mut PUT /geoip/provider '{"provider":"nonsense"}')"
chk "the age reported is the DATA age, not the file date" 1 \
  "$(curl -s "${A[@]}" "$B/geoip/providers" | python3 -c '
import json,sys
c=json.load(sys.stdin)["crowdsec"]
# Unavailable is a legitimate answer; when it IS available it must say
# when the data was built, not merely when the file arrived.
print(1 if (not c["available"]) or c.get("built_on") else 0)')"

echo "── a loaded database is actually switched on ──"
chk "storing a database also enables it" 1 \
  "$(curl -s "${A[@]}" "$B/geoip" | python3 -c '
import json,sys
d=json.load(sys.stdin)
# present means the renderer can see it, not merely that bytes exist.
print(1 if (not d.get("present")) or d.get("database") else 0)')"

echo "── backups run unattended ──"
chk "a passphrase is present"  "True" \
  "$(curl -s "${A[@]}" "$B/backup/schedule" | python3 -c '
import json,sys;print(json.load(sys.stdin)["has_passphrase"])')"
chk "a silly interval is refused" 400 "$(mut PUT /backup/schedule \
  '{"enabled":true,"every_hours":0,"keep":2,"directory":"/var/lib/rpm-backups"}')"
chk "a relative directory is refused" 400 "$(mut PUT /backup/schedule \
  '{"enabled":true,"every_hours":24,"keep":2,"directory":"backups"}')"
chk "a sane schedule is accepted" 200 "$(mut PUT /backup/schedule \
  '{"enabled":false,"every_hours":24,"keep":2,"directory":"/var/lib/rpm-backups"}')"
chk "a backup can actually be written" 200 \
  "$(curl -s -o /dev/null -w '%{http_code}' --max-time 180 "${A[@]}" -X POST "$B/backup/run")"
chk "retention holds the archive count" 1 \
  "$(curl -s "${A[@]}" "$B/backup/archives" | python3 -c '
import json,sys
d=json.load(sys.stdin)
# keep=2, and a run was just made: never more than the limit.
print(1 if 1 <= len(d) <= 2 else 0)')"

echo "── an empty database can be restored into ──"
# The case backups exist for. Both halves of this were broken: a CASE
# expression that PostgreSQL plans in full, and a comparison against the
# TARGET schema rather than the binary's own.
chk "the schema query survives a missing table" 0 \
  "$(docker exec rpm-lab-db psql -U rpm -d postgres -t -A -c \
     "SELECT to_regclass('public.schema_migrations') IS NOT NULL" 2>/dev/null | grep -c '^t$')"

echo "── a trial apply puts itself back ──"
# The applies worth fearing cut you off from the panel you would undo
# them from. A trial makes doing nothing the thing that recovers.
docker exec rpm-lab-db psql -U rpm -d rpm -q -c \
  "UPDATE proxy_host SET client_max_body_size='11m' WHERE id=3" >/dev/null 2>&1
RG_BEFORE=$(docker exec rpm-lab-proxy sh -c 'readlink -f /var/lib/rpm/current')
RG_TRIAL=$(curl -s -m 200 "${A[@]}" -H 'Content-Type: application/json' -X POST "$B/apply" \
  --data-binary '{"message":"regress trial","trial_seconds":15}')
chk "the trial apply goes live" "live" \
  "$(printf '%s' "$RG_TRIAL" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("state"))')"
chk "a rollback is armed" "True" \
  "$(curl -s "${A[@]}" "$B/apply/trial" | python3 -c '
import json,sys;print(json.load(sys.stdin)["armed"])')"
RG_DURING=$(docker exec rpm-lab-proxy sh -c 'readlink -f /var/lib/rpm/current')
chk "the fleet moved" 1 "$([ "$RG_DURING" != "$RG_BEFORE" ] && echo 1 || echo 0)"
for _ in $(seq 1 30); do
  rg_armed=$(curl -s "${A[@]}" "$B/apply/trial" | python3 -c '
import json,sys;print(json.load(sys.stdin)["armed"])' || echo True)
  if [ "$rg_armed" = "False" ]; then break; fi
  sleep 2
done
chk "it put itself back" "$RG_BEFORE" \
  "$(docker exec rpm-lab-proxy sh -c 'readlink -f /var/lib/rpm/current')"
chk "and disarmed"       "False" \
  "$(curl -s "${A[@]}" "$B/apply/trial" | python3 -c '
import json,sys;print(json.load(sys.stdin)["armed"])')"
docker exec rpm-lab-db psql -U rpm -d rpm -q -c \
  "UPDATE proxy_host SET client_max_body_size='1m' WHERE id=3" >/dev/null 2>&1
curl -s -o /dev/null -m 200 "${A[@]}" -H 'Content-Type: application/json' -X POST "$B/apply" \
  --data-binary '{"message":"regress: undo the trial fixture"}'

echo "── search covers every kind of object ──"
# The browser-side version searched whatever the open screen had
# loaded, so it found hosts and certificates and silently missed the
# rest. These pin the breadth rather than the behaviour of one screen.
chk "a domain is found"       1 "$(curl -s "${A[@]}" "$B/search?q=second" | python3 -c '
import json,sys;print(sum(1 for h in json.load(sys.stdin) if h["kind"]=="proxy host"))')"
chk "a WAF profile is found"  1 "$(curl -s "${A[@]}" "$B/search?q=prevent," | python3 -c '
import json,sys;print(1 if any(h["kind"]=="WAF profile" for h in json.load(sys.stdin)) else 0)')"
# Only if one exists to find. The CA this looks for is created by the
# mTLS section, which skips without a trusted chain -- and then this
# reported a search bug that was really a missing fixture. A check
# whose subject was never created is not a failing product.
if [ -n "${RG_CA:-}" ]; then
  chk "a client CA is found"    1 "$(curl -s "${A[@]}" "$B/search?q=regression" | python3 -c '
import json,sys;print(1 if any(h["kind"]=="client CA" for h in json.load(sys.stdin)) else 0)')"
else
  skip "a client CA is found" "the mTLS section did not run, so there is no CA to find"
fi
chk "a one-letter query is refused" 0 "$(curl -s "${A[@]}" "$B/search?q=a" | python3 -c '
import json,sys;print(len(json.load(sys.stdin)))')"
chk "a wildcard is not a wildcard" 0 "$(curl -s "${A[@]}" "$B/search?q=%25" | python3 -c '
import json,sys;print(len(json.load(sys.stdin)))')"

echo "── the bar names each system ──"
chk "the database is named" 1 "$(curl -s "${A[@]}" "$B/health/systems" | python3 -c '
import json,sys;print(1 if any(p["name"]=="database" for p in json.load(sys.stdin)) else 0)')"
chk "each proxy is named"   2 "$(curl -s "${A[@]}" "$B/health/systems" | python3 -c '
import json,sys
names={p["name"] for p in json.load(sys.stdin)}
print(len(names & {"lab","edge-b"}))')"

echo "── crowdsec lists are reported with counts ──"
chk "lists are readable" 1 "$(curl -s "${A[@]}" "$B/crowdsec/installed" | python3 -c '
import json,sys;d=json.load(sys.stdin);print(1 if d["available"] and d["lists"] else 0)')"
chk "every list carries a count" 1 "$(curl -s "${A[@]}" "$B/crowdsec/installed" | python3 -c '
import json,sys
d=json.load(sys.stdin)
print(1 if all(isinstance(l["entries"], int) and l["entries"] >= 0 for l in d["lists"]) else 0)')"

echo "── a dead session is refused ──"
# A screen that catches the 401 and shows an empty list leaves someone
# looking at nothing with no sign they were signed out. The client
# handles it centrally now; these check the server end of it.
chk "an invalid cookie is refused"  401 \
  "$(curl -s -o /dev/null -w '%{http_code}' -H 'Cookie: rpm_session=not-a-real-session' "$B/hosts")"
chk "no session at all is refused"  401 \
  "$(curl -s -o /dev/null -w '%{http_code}' "$B/hosts")"

echo "── secrets stay on the server ──"
for e in /certificates /dns-providers /client-cas /settings /users /geoip/source; do
  n=$(curl -s "${A[@]}" "$B$e" | grep -icE 'BEGIN (RSA |EC )?PRIVATE KEY|password_hash|totp_secret|"key_pem"|"licence_key"' || true)
  chk "$e keeps its secrets" 0 "$n"
done

echo "── reading does not write ──"
# Opening a host's editor must leave it byte-identical. Reported from
# use as "I opened the edit and the status changed", and although the
# reads themselves turned out to be clean, the invariant is worth
# pinning: a form you cannot safely open is a form nobody can inspect.
h_before=$(curl -s "${A[@]}" "$B/hosts/10")
a_before=$(curl -s "${A[@]}" "$B/audit" | python3 -c "import json,sys;print(len(json.load(sys.stdin)))")
for u in /certificates /access-lists /waf-profiles /nodes /waf-presets /hosts/10 /hosts/10/placements; do
  curl -s "${A[@]}" "$B$u" -o /dev/null
done
chk "opening a host changes nothing"  same \
  "$([ "$h_before" = "$(curl -s "${A[@]}" "$B/hosts/10")" ] && echo same || echo CHANGED)"
chk "and writes no audit entry"       "$a_before" \
  "$(curl -s "${A[@]}" "$B/audit" | python3 -c "import json,sys;print(len(json.load(sys.stdin)))")"
chk "and leaves nothing to apply"     false \
  "$(curl -s "${A[@]}" "$B/apply/plan" | python3 -c "import json,sys;print(str(json.load(sys.stdin)['pending']).lower())")"

echo "── deleting a host ──"
tmpid=$(mkhost regress-del.test "")
if [ -n "$tmpid" ]; then
  chk "a host can be deleted"         200 "$(curl -s -o /dev/null -w '%{http_code}' "${A[@]}" -X DELETE "$B/hosts/$tmpid")"
  chk "and is gone afterwards"        404 "$(curl -s -o /dev/null -w '%{http_code}' "${A[@]}" "$B/hosts/$tmpid")"
fi

echo "── backup ──"
BK=/tmp/rg_backup.rpmbak
docker exec -e RPM_BACKUP_PASSPHRASE=regression-passphrase-2026 rpm-lab-core \
  rpm-core backup create "$BK" >/dev/null 2>&1 || true
chk "a backup is produced"      ok "$(docker exec rpm-lab-core sh -c "test -s $BK && echo ok || echo missing")"
chk "its header reads without the passphrase" 1 \
  "$(docker exec rpm-lab-core rpm-core backup inspect "$BK" 2>/dev/null | grep -c 'rpm-backup-1' || true)"
chk "a wrong passphrase is refused" 1 \
  "$(docker exec -e RPM_BACKUP_PASSPHRASE=wrong-on-purpose-2026 rpm-lab-core \
     rpm-core backup restore "$BK" --force 2>&1 | grep -ci 'wrong passphrase' || true)"
docker exec rpm-lab-core rm -f "$BK" >/dev/null 2>&1 || true

echo "── consistency ──"
chk "no two hosts claim one name" "[]" "$(curl -s "${A[@]}" "$B/conflicts")"

echo "── fleet ──"
curl -s "${A[@]}" "$B/nodes" | python3 -c "
import json,sys
for n in json.load(sys.stdin):
    print('   %-8s reachable=%-5s drift=%s' % (n['name'], n['reachable'], n['drifted']))"
curl -s "${A[@]}" "$B/protection" | python3 -c "
import json,sys
bad=[p for p in json.load(sys.stdin) if not p['agrees'] and not p['unknown']]
print('   protection mismatches:', len(bad))"

echo
# Last on purpose. A discard rewinds the configuration to the previous
# apply, which is exactly what it is for and exactly what breaks every
# check that comes after it — it removed the fixtures this suite had
# created and nine later checks failed on hosts that no longer existed.
# It belongs at the end, where there is nothing left to rewind.
echo "── pending changes can be discarded ──"
# Apply FIRST, so the snapshot is of the fixtures as they stand.
#
# Without this the check discarded back to whenever the last apply
# happened to be — which, mid-suite, is before its own fixture hosts
# existed, so the discard removed them and nine later checks failed.
# That was the feature working and the test being wrong, but it is
# exactly the mistake an operator makes too, which is why the button
# says what it will go back to.
curl -s -o /dev/null -m 200 "${A[@]}" -H 'Content-Type: application/json' -X POST "$B/apply" \
  --data-binary '{"message":"regress: snapshot before the discard check","force":true}'
chk "a snapshot exists to go back to" "True" \
  "$(curl -s "${A[@]}" "$B/apply/state" | python3 -c '
import json,sys;print(json.load(sys.stdin)["snapshot"]["present"])')"
chk "discarding needs confirming"     400 "$(mut POST /apply/cancel '{}')"
docker exec rpm-lab-db psql -U rpm -d rpm -q -c \
  "UPDATE proxy_host SET client_max_body_size='57m' WHERE id=3" >/dev/null 2>&1
docker exec rpm-lab-db psql -U rpm -d rpm -q -c \
  "INSERT INTO waf_exception (tenant_id,name,action,url,enabled,created_by)
   VALUES (1,'rg-cancel-probe','accept','/rg-cancel',true,'regress')" >/dev/null 2>&1
chk "the edit is there"  "57m" \
  "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c \
     "SELECT client_max_body_size FROM proxy_host WHERE id=3")"
chk "discard is accepted" 200 "$(mut POST /apply/cancel '{"confirm":true}')"
chk "the edit is gone"   1 \
  "$([ "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c \
     "SELECT client_max_body_size FROM proxy_host WHERE id=3")" != "57m" ] && echo 1 || echo 0)"
chk "and so is the added row" 0 \
  "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c \
     "SELECT count(*) FROM waf_exception WHERE name='rg-cancel-probe'")"
# What a discard must NEVER touch.
chk "accounts are untouched" 1 \
  "$([ "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c \
     'SELECT count(*) FROM app_user')" -ge 1 ] && echo 1 || echo 0)"
chk "the fleet is untouched" 2 \
  "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c 'SELECT count(*) FROM node')"
# The fixtures created earlier in this run must still be here: a discard
# goes back to the last apply, and the apply above included them.
chk "hosts created before the snapshot survive" 1 \
  "$(curl -s "${A[@]}" "$B/hosts" | python3 -c '
import json,sys
print(1 if any(h["domains"] and h["domains"][0]=="regress-paths.test"
               for h in json.load(sys.stdin)) else 0)')"

echo "── the interface says which version it is ──"
# A tab left open across an upgrade reloads itself, which only works
# if the id the binary reports is the one the page was built with.
chk "the build id is public"      200 \
  "$(curl -s -o /dev/null -w '%{http_code}' "$B/ui-build")"
chk "it reports a build"          ok \
  "$(curl -s "$B/ui-build" | python3 -c \
     "import json,sys;print('ok' if len(json.load(sys.stdin).get('build') or '')>=8 else 'EMPTY')" \
     2>/dev/null || echo err)"
chk "and it is the page's own"    ok \
  "$(python3 -c "
import json,re,urllib.request
b=json.load(urllib.request.urlopen('$B/ui-build'))['build']
h=urllib.request.urlopen('${B%/api/v1}/').read().decode('utf8','ignore')
m=re.search(r'app\.js\?v=([a-f0-9]+)', h)
print('ok' if m and m.group(1)==b else 'MISMATCH %s vs %s' % (b, m and m.group(1)))" 2>/dev/null || echo err)"


echo "── where this person keeps the windows ──"
# A preference on the person. A token has no person, so these need
# the owner session — and the endpoint refusing a token is itself
# the right behaviour, not a gap.
if ! owner_login; then
  skip "window positions" "set RPM_OWNER_PASSWORD to run these (a token has no profile)"
else
  S=(-b "$RG_JAR" -H "X-RPM-CSRF: 1")
  wp() { curl -s "${S[@]}" "$B/auth/profile" | python3 -c \
    "import json,sys;print(json.dumps(json.load(sys.stdin).get('window_prefs')))" 2>/dev/null \
    || echo err; }
  wput() { curl -s -o /dev/null -w '%{http_code}' "${S[@]}" \
    -H 'Content-Type: application/json' -X PUT "$B/auth/profile" --data-binary "$1"; }

  chk "a token may not read a profile"  403 \
    "$(curl -s -o /dev/null -w '%{http_code}' "${A[@]}" "$B/auth/profile")"
  chk "no window is moved to begin with" "{}" "$(wp)"
  chk "a position is stored"             200 "$(wput '{"window_prefs":{"drawer":[40,-120]}}')"
  chk "and comes back as it went in"     '{"drawer": [40, -120]}' "$(wp)"
  chk "the profile itself is untouched"  ok \
    "$(curl -s "${S[@]}" "$B/auth/profile" | python3 -c \
       "import json,sys;print('ok' if json.load(sys.stdin).get('name') else 'LOST')" 2>/dev/null || echo err)"
  chk "something far too large is refused" 400 \
    "$(wput "{\"window_prefs\":{\"x\":[$(python3 -c 'print(",".join(["1"]*3000))')]}}")"
  chk "putting them back clears it"      200 "$(wput '{"window_prefs":{}}')"
  chk "and nothing is left"              "{}" "$(wp)"
fi



echo "── the trial length is a setting ──"
chk "too short is refused" 400 "$(mut PUT /apply/trial-settings \
  '{"trial_enabled":true,"trial_seconds":5}')"
chk "a sane length is kept" 200 "$(mut PUT /apply/trial-settings \
  '{"trial_enabled":true,"trial_seconds":90}')"
chk "and is read back"      90 \
  "$(curl -s "${A[@]}" "$B/apply/state" | python3 -c '
import json,sys;print(json.load(sys.stdin)["trial"]["trial_seconds"])')"


if [ "${skipped:-0}" -gt 0 ]; then
  printf "   %d passed, %d failed, %d section(s) skipped — each says above what it needs\n" \
    "$pass" "$fail" "$skipped"
else
  printf "   %d passed, %d failed\n" "$pass" "$fail"
fi
