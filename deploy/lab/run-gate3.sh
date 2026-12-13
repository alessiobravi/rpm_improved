#!/usr/bin/env bash
# Phase 1 gate 3/4: prevent mode blocks a real attack; clean traffic is untouched.
set -uo pipefail
BASE="http://127.0.0.1:8080"
pass=0; fail=0
check() { # name expected_code url [curl args...]
  local name="$1" want="$2" url="$3"; shift 3
  local got; got=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@" "$url")
  if [ "$got" = "$want" ]; then printf '  PASS  %-46s %s\n' "$name" "$got"; pass=$((pass+1))
  else printf '  FAIL  %-46s got %s, want %s\n' "$name" "$got" "$want"; fail=$((fail+1)); fi
}

echo "== the policy must be APPLIED, not merely parsed =="
# This is the failure that cost most of gate 3: with a v1beta2 policy, cpnano
# reports "Policy load status: Success" while "Last policy update" stays None,
# the attachment forwards nothing, and every attack sails through with 200.
# A WAF that looks installed and protects nothing is worse than no WAF.
LPU=$(docker exec rpm-lab-agent cpnano -s 2>/dev/null | sed -n 's/^Last policy update: *//p' | tr -d '\r' | head -1)
if [ -n "$LPU" ] && [ "$LPU" != "None" ]; then
  printf '  PASS  %-46s %s\n' "policy applied" "$LPU"; pass=$((pass+1))
else
  printf '  FAIL  %-46s %s\n' "policy applied" "${LPU:-None}"; fail=$((fail+1))
fi
echo

echo "== clean traffic must pass =="
check "GET /"                                  200 "$BASE/"
check "GET /api/users?page=2"                  200 "$BASE/api/users?page=2"
check "POST benign form"                       200 "$BASE/login" -X POST -d 'user=alice&pass=correcthorse'

echo
echo "== attacks must be blocked =="
check "SQLi in query (UNION SELECT)"           403 "$BASE/search?q=%27%20UNION%20SELECT%20NULL%2Cversion%28%29--"
check "SQLi in query (OR 1=1)"                 403 "$BASE/item?id=1%27%20OR%20%271%27%3D%271"
check "SQLi in POST body"                      403 "$BASE/login" -X POST -d "user=admin'--&pass=x"
check "XSS in query"                           403 "$BASE/p?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
check "path traversal"                         403 "$BASE/static?f=../../../../etc/passwd"
check "command injection"                      403 "$BASE/ping?host=127.0.0.1%3Bcat%20%2Fetc%2Fpasswd"

echo
echo "-- $pass passed, $fail failed --"
[ "$fail" -eq 0 ]
