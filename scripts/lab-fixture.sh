#!/usr/bin/env bash
# Build the representative lab from nothing.
#
# Run it ON the proxy host, after `rpm-core migrate`, against an empty
# database. It creates exactly what scripts/regress.sh expects.
#
# This exists because the lab was once assembled by hand over weeks and
# then lost in a moment. A fixture you cannot rebuild from a file is a
# fixture you are one mistake away from losing, and "check the host's
# configuration" is not a recovery plan.
set -euo pipefail

# Where this script's durable output goes -- passwords, the token, the
# cookie jar. Defined HERE because the owner-creation step below writes
# into it, and that step runs long before the section that describes it.
#
# It used to be assigned down there, which worked on every lab that
# already had an owner, because then the write is skipped. On a genuinely
# empty database -- the one case this script exists for -- it aborted on
# an unbound variable. A fixture that cannot rebuild from nothing is the
# thing the comment below warns about, and it was this file.
#
# /opt/rpm-lab is where the lab's other durable state already lives.
STATE="${RPM_LAB_STATE:-/opt/rpm-lab}"
mkdir -p "$STATE"; chmod 700 "$STATE"

IP=$(docker inspect rpm-lab-core --format '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' | awk '{print $1}')
B="http://$IP:8081/api/v1"

say() { printf "   %-44s %s\n" "$1" "$2"; }
# Every call is checked. The first version piped creation to /dev/null and
# reported success for requests that had 405'd, which is how a fixture
# ends up half-built and the regression blames the product.
need() { # description, json-or-error
  case "$2" in
    # Already there is not a failure: this script is also how a damaged
    # lab is repaired, and that means running it over existing rows.
    *'already'*|*'in use'*|*'duplicate'*)
        printf "   %-44s already present\n" "$1" ;;
    *'"error"'*|"")
        printf "   %-44s FAILED: %s\n" "$1" "${2:-no response}"; exit 1 ;;
    *)  printf "   %-44s ok\n" "$1" ;;
  esac
}

# --- a tenant ----------------------------------------------------------------
# Migrations build the schema; they do not create a tenant. Without one
# there is nothing for a user or a token to belong to, and both fail with
# "no tenant exists yet".
if [ "$(docker exec rpm-lab-db psql -U rpm -d rpm -t -A -c 'SELECT count(*) FROM tenant;')" = "0" ]; then
  docker exec rpm-lab-core rpm-core seed >/dev/null
  say "tenant seeded" "default"
fi
# seed leaves the slug empty; tenancy wants one.
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "UPDATE tenant SET slug='default' WHERE slug IS NULL OR slug='';" >/dev/null


# --- an owner, and a token for the regression --------------------------------
# The real owner is created once if absent and never touched again --
# in particular its password is never reset by this script.
if ! docker exec rpm-lab-core rpm-core user list 2>/dev/null | grep -q lab-owner@rpm.invalid; then
  docker exec rpm-lab-core rpm-core user add lab-owner@rpm.invalid "Lab owner" >"$STATE/lab-owner-pw" 2>&1 || true
  say "owner created" "password in $STATE/lab-owner-pw on the host"
fi
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "UPDATE app_user SET platform_admin=true WHERE id=(SELECT min(id) FROM app_user);" >/dev/null
# Idempotent. A token's secret is shown once and never stored readable, so
# an existing "regress" cannot be recovered; and revoking leaves the NAME
# in place, which still blocks reuse. The row is removed outright -- this
# is a lab fixture, not an audit trail.
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "DELETE FROM api_token WHERE name='regress';" >/dev/null
TOK=$(docker exec rpm-lab-core rpm-core token new regress --scopes read,write,apply --days 3650 2>&1 \
      | grep -oE 'rpm_[A-Za-z0-9_-]{16,}' | head -1)
[ -n "$TOK" ] || { echo "   could not mint a token"; exit 1; }
echo "$TOK" > "$STATE/m1tok"
say "token minted" "$STATE/m1tok"

A=(-H "Authorization: Bearer $TOK" -H "Content-Type: application/json")
# `rpm-core seed` grants the tenant nothing, so every capability the
# fixture goes on to configure is refused with "not enabled for this
# tenant". Creating a tenant through the API grants all of it (orgs.go),
# which is why the gap is invisible in the product and shows up only
# here: seed is a lab shortcut that predates entitlements and was never
# taught about them.
#
# Placed after the token exists, because the list is ASKED FOR rather
# than written here. A literal list was right for about four minutes: it
# was copied from the source, the source had three more, and the fixture
# failed on the first one it had not been told about. Whatever the build
# declares is what the tenant gets.
CAPS=$(curl -s "${A[@]}" "$B/capabilities" | python3 -c "
import json,sys
try:
    d = json.load(sys.stdin)
    ks = [c['key'] for c in d] if isinstance(d, list) else [c['key'] for c in d.get('capabilities', [])]
    print(','.join(k for k in ks if k))
except Exception:
    pass")
[ -n "$CAPS" ] || { echo "could not read the capability list from the build" >&2; exit 1; }
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "INSERT INTO tenant_capability (tenant_id, capability)
   SELECT t.id, c FROM tenant t
     CROSS JOIN unnest(string_to_array('$CAPS', ',')) AS c
    WHERE t.slug='default'
   ON CONFLICT DO NOTHING;" >/dev/null
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "INSERT INTO tenant_node (tenant_id, node_id)
   SELECT t.id, n.id FROM tenant t CROSS JOIN node n WHERE t.slug='default'
   ON CONFLICT DO NOTHING;" >/dev/null
say "capabilities granted" "$CAPS"
post() { curl -s "${A[@]}" -X POST "$B$1" --data-binary "$2"; }

# --- a signed-in session -----------------------------------------------------
# Some routes refuse an API token outright: changing protection or settings
# is a role decision, and a token has no person behind it. The fixture
# therefore signs in as the owner for those.
# A fixture account of its own. The first version reset the OWNER's
# password on every run to get a session -- which locked the actual
# person out of their own panel, repeatedly, with no warning. A test
# must not change a human's credentials to do its job.
# Credentials outlive the reboot now.
#
# These lived in /tmp, which a reboot empties. Twice in one day the
# regression suite could not run because the token and the owner
# password had evaporated, and both had to be re-minted before anything
# could be checked -- at exactly the moment when checking mattered,
# because the machine had just come back up.
#
# Set at the top of the script, not here: it is read while the owner is
# created, which happens earlier.

LABUSER='lab-fixture@rpm.invalid'
# Generated per run rather than written here. This account holds the
# owner role, and a constant owner password in a public repository is
# a working credential for every lab anybody has left reachable. The
# value is written to a file outside the repository and printed at
# the end, for the regression suite to pick up.
LABPWFILE="${RPM_LAB_PW_FILE:-$STATE/rpm-lab-password}"
LABPW=$(head -c 64 /dev/urandom | base64 | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c1-28)
umask 077
printf '%s' "$LABPW" > "$LABPWFILE"
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "DELETE FROM app_user WHERE email='$LABUSER';" >/dev/null
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "INSERT INTO app_user (tenant_id,email,name,password_hash,roles,must_change_pw)
   VALUES (1,'$LABUSER','Lab fixture','',ARRAY['owner'],false);" >/dev/null
docker exec rpm-lab-core rpm-core user passwd "$LABUSER" >"$STATE/lab-reset" 2>&1
TMPPW=$(grep -oE '[A-Za-z0-9!@#%^&*_+=-]{16,}' "$STATE/lab-reset" | head -1)
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "UPDATE app_user SET must_change_pw=false WHERE email='$LABUSER';" >/dev/null
C="$STATE/lab-cookies"; rm -f $C
curl -s -c $C -H "Content-Type: application/json" -X POST "$B/auth/login" \
  --data-binary "{\"email\":\"$LABUSER\",\"password\":\"$TMPPW\"}" -o /dev/null
curl -s -b $C -c $C -H "Content-Type: application/json" -H "X-RPM-CSRF: 1" \
  -X POST "$B/auth/password" \
  --data-binary "{\"current\":\"$TMPPW\",\"new\":\"$LABPW\"}" -o /dev/null
rm -f $C
curl -s -c $C -H "Content-Type: application/json" -X POST "$B/auth/login" \
  --data-binary "{\"email\":\"$LABUSER\",\"password\":\"$LABPW\"}" -o /dev/null
say "signed in as the fixture account" "$LABUSER"
upost() { curl -s -b $C -H "Content-Type: application/json" -H "X-RPM-CSRF: 1" \
          -X POST "$B$1" --data-binary "$2"; }

# --- the two proxies ---------------------------------------------------------
# Inserted directly: there is no POST /nodes. A node is infrastructure, not
# a tenant resource, so it is registered where the containers are defined
# rather than through the panel.
#
# The URLs are the PROXY containers, not rpm-lab-agent. Our reload agent
# runs inside the proxy; rpm-lab-agent is open-appsec's agent, which is a
# different thing that happens to have a similar name.
docker exec rpm-lab-db psql -U rpm -d rpm -c "
  INSERT INTO node (tenant_id, name, agent_url, enabled)
  VALUES (1,'lab','http://rpm-proxy:9443',true),
         (1,'edge-b','http://rpm-proxy-b:9443',true)
  ON CONFLICT (tenant_id, name) DO UPDATE SET agent_url=EXCLUDED.agent_url, enabled=true;
" >/dev/null
# `rpm-core seed` also registers a node called 'local' at 127.0.0.1:9443
# -- the agent as seen from inside the CORE container, where nothing
# listens. Apply refuses to proceed while any enabled node is
# unreachable, correctly, so that one node blocks every rollout and the
# failure names the node rather than the seed that invented it.
#
# Removed, not disabled: the suite counts the fleet, and a disabled node
# is still a node.
docker exec rpm-lab-db psql -U rpm -d rpm -c \
  "DELETE FROM node WHERE name='local';" >/dev/null
say "nodes" "lab, edge-b (seed's 'local' removed)"

# --- protection profiles -----------------------------------------------------
# Protection comes from a shared profile (ADR-013), so hosts need one or
# they enforce nothing. Creating a profile is a role decision, hence upost.
# Re-runnable: an existing profile is reused rather than recreated. A
# fixture you can only run against a virgin database is a fixture you
# cannot use to repair one.
# A host is found by its FIRST domain. The API does not refuse a second
# host claiming the same name -- nginx serves the first and ignores the
# rest -- so a fixture that blindly POSTs creates exactly the silent
# conflict the panel now warns about. Ask first.
hostby() { # domain -> id, or empty
  curl -s "${A[@]}" "$B/hosts" | python3 -c "
import json,sys
for h in json.load(sys.stdin):
    if h['domains'] and h['domains'][0]==sys.argv[1]: print(h['id'])" "$1"
}
upsert() { # domain, json -> id
  local id; id=$(hostby "$1")
  if [ -n "$id" ]; then
    curl -s "${A[@]}" -X PUT "$B/hosts/$id" --data-binary "$2" >/dev/null
    printf "   %-44s updated\n" "$1" >&2; echo "$id"
  else
    local r; r=$(post /hosts "$2")
    case "$r" in *'"error"'*) printf "   %-44s FAILED: %s\n" "$1" "$r" >&2; exit 1 ;; esac
    printf "   %-44s created\n" "$1" >&2
    echo "$r" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))'
  fi
}

byname() { # name -> id, or empty; case does not make a new profile
  curl -s "${A[@]}" "$B/waf-profiles" | python3 -c "
import json,sys
for p in json.load(sys.stdin):
    if p['name'].lower()==sys.argv[1].lower(): print(p['id']); break" "$1"
}
PREV=$(byname prevent)
[ -n "$PREV" ] || PREV=$(upost /waf-profiles '{"name":"prevent",
  "description":"Blocks what it is confident about.","mode":"prevent",
  "min_confidence":"high","is_default":true,"sort_order":10}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))')
DET=$(byname detect)
[ -n "$DET" ] || DET=$(upost /waf-profiles '{"name":"detect",
  "description":"Logs and allows. For tuning before enforcing.","mode":"detect",
  "min_confidence":"high","sort_order":20}' \
  | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))')
[ -n "$PREV" ] && [ -n "$DET" ] || { echo "   profiles FAILED"; exit 1; }
say "profiles" "prevent=$PREV detect=$DET"

# --- things hosts attach to ---------------------------------------------------
# Created before the hosts, because a host references them by id and an
# access list nobody uses renders no htpasswd file at all.
aclby() { curl -s "${A[@]}" "$B/access-lists" | python3 -c "
import json,sys
for a in json.load(sys.stdin):
    if a['name']=='staff only': print(a['id'])"; }
# The fixture's one password. Generated rather than written here: this
# file is public, and a literal would be a working credential for every
# lab built from it. Override it if a test needs a known value.
# Truncated by the shell rather than by `| head -c 20`. /dev/urandom
# never ends, so head closes the pipe while tr is still writing, tr dies
# of SIGPIPE, and `set -o pipefail` turns that into status 141 and an
# abort -- but only sometimes, depending on which process is scheduled
# first. It aborted this script here on a fresh lab after passing on
# every lab that already had the fixture, which is the kind of failure
# that gets called flaky instead of fixed. Nothing reads short now, so
# nothing can be signalled.
if [ -z "${LAB_STAFF_PASSWORD:-}" ]; then
  _rand=$(head -c 256 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')
  LAB_STAFF_PASSWORD="${_rand:0:20}"
  unset _rand
  [ ${#LAB_STAFF_PASSWORD} -eq 20 ] || { echo "could not generate a password" >&2; exit 1; }
fi
ACL=$(aclby)
[ -n "$ACL" ] || { upost /access-lists '{"name":"staff only","satisfy_any":false,"pass_auth":false,
  "rules":[{"directive":"allow","address":"172.18.0.0/16"},{"directive":"deny","address":"all"}],
  "users":[{"username":"staff","password":"'"$LAB_STAFF_PASSWORD"'"}]}' >/dev/null; ACL=$(aclby); }
say "access list" "staff only (id $ACL)"

cacheby() { curl -s "${A[@]}" "$B/cache-profiles" | python3 -c "
import json,sys
for c in json.load(sys.stdin):
    if c['name']=='lab': print(c['id'])"; }
CACHE=$(cacheby)
[ -n "$CACHE" ] || { upost /cache-profiles '{"name":"lab","valid_200_s":60,
  "stale_while_revalidate":true}' >/dev/null; CACHE=$(cacheby); }
say "cache profile" "lab (id $CACHE)"

# --- hosts the regression depends on -----------------------------------------
# second.example.com: prevent, with an exception on parameter q.
H2=$(upsert second.example.com "{\"domains\":[\"second.example.com\"],\"scheme\":\"http\",
  \"listen_port\":80,\"backends\":[{\"host\":\"rpm-lab-echo\",\"port\":80}],\"enabled\":true,
  \"waf_profile_id\":$PREV,\"cache_profile_id\":$CACHE}")
# lb.example.net: two backends, so load balancing is exercised.
# detect, so the regression can prove a per-host mode genuinely differs.
upsert lb.example.net "{\"domains\":[\"lb.example.net\"],\"scheme\":\"http\",\"listen_port\":80,
  \"backends\":[{\"host\":\"rpm-lab-echo\",\"port\":80,\"weight\":2},
              {\"host\":\"rpm-lab-echo\",\"port\":80,\"weight\":1}],\"enabled\":true,
  \"waf_profile_id\":$DET}" >/dev/null

# The exception the regression checks: parameter q is exempt on that host.
# Every one of these is keyed on something stable, because the API will
# happily create a second identical row and the renderer will emit it.
excby() { curl -s "${A[@]}" "$B/exceptions" | python3 -c "
import json,sys
for e in json.load(sys.stdin):
    if e['name']=='q is a search box': print(e['id'])" | head -1; }
if [ -z "$(excby)" ]; then
  need "exception on q" "$(upost /exceptions "{\"name\":\"q is a search box\",
    \"proxy_host_id\":$H2,\"param_name\":\"q\",\"enabled\":true,
    \"comment\":\"regression fixture\"}")"
else
  say "exception on q" "already present"
fi

# A detect host carrying the presets the regression checks.
# Carries the access list too, so the htpasswd path is actually rendered:
# an access list no host uses writes no file and proves nothing.
upsert detect.example.net "{\"domains\":[\"detect.example.net\"],\"scheme\":\"http\",
  \"listen_port\":80,\"backends\":[{\"host\":\"rpm-lab-echo\",\"port\":80}],\"enabled\":true,
  \"waf_profile_id\":$PREV,\"waf_presets\":[\"wordpress\",\"search\"],
  \"access_list_id\":$ACL}" >/dev/null

# old.example.net: a redirection, which the regression follows.
redby() { curl -s "${A[@]}" "$B/redirects" | python3 -c "
import json,sys
for r in json.load(sys.stdin):
    if 'old.example.net' in (r.get('domains') or []): print(r['id'])" | head -1; }
if [ -z "$(redby)" ]; then
  need "redirection old.example.net" "$(post /redirects '{"domains":["old.example.net"],
    "forward_domain_name":"second.example.com","forward_scheme":"http","forward_http_code":302,
    "preserve_path":true,"enabled":true}')"
else
  say "redirection old.example.net" "already present"
fi

# --- the rest of a representative estate ------------------------------------
# These exercise rendering paths the regression does not assert on but the
# product depends on: an htpasswd file written for the worker to read, a
# stream server block, and a cache zone.
# Keyed on the listening port: two streams on one port is a configuration
# nginx cannot honour, and the API does not stop you creating it.
streamby() { curl -s "${A[@]}" "$B/streams" | python3 -c "
import json,sys
for x in json.load(sys.stdin):
    if x['incoming_port']==15432: print(x['id'])" | head -1; }
if [ -z "$(streamby)" ]; then
  need "stream" "$(upost /streams '{"incoming_port":15432,"forwarding_host":"rpm-lab-echo",
    "forwarding_port":80,"tcp_forwarding":true,"udp_forwarding":false,"enabled":true}')"
else
  say "stream" "already on 15432"
fi

curl -s "${A[@]}" -X POST "$B/apply" --data-binary '{"message":"lab fixture"}' \
  | python3 -c 'import json,sys;d=json.load(sys.stdin);print("   apply".ljust(47), d.get("state"), "rev", d.get("revision"))'

echo
echo "   The fixture owner's password is in $LABPWFILE (this run only)."
echo "   Now run: RPM_OWNER_PASSWORD=\$(cat $LABPWFILE) bash scripts/regress.sh"
