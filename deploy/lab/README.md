# Phase 1 lab — how to test it

Three containers: the open-appsec agent, our stock-nginx proxy with the attachment **we compiled**,
and a trivial upstream (`traefik/rpm-lab-echo`). Stock official nginx 1.30.4.

Runs on whatever host you point `$LAB_HOST` at, published on port **8080**.

Set it once per shell:

```bash
export LAB_HOST=lab.example.net
```

Every command below reads it, so nothing here names a machine.

---

## 1. Thirty-second check, from anywhere

A clean request is proxied. An attack never reaches the upstream.

```bash
# clean -> 200, served by rpm-lab-echo
curl -i http://$LAB_HOST:8080/

# SQLi -> 403, blocked by open-appsec before the upstream is touched
curl -i "http://$LAB_HOST:8080/search?q=%27%20UNION%20SELECT%20NULL%2Cversion%28%29--"

# XSS -> 403
curl -i "http://$LAB_HOST:8080/p?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

# path traversal -> 403
curl -i "http://$LAB_HOST:8080/static?f=../../../../etc/passwd"
```

In a browser, the blocked one is:
`http://$LAB_HOST:8080/search?q=%27%20UNION%20SELECT%20NULL%2Cversion%28%29--`

A `200` shows rpm-lab-echo's echo of your request. A `403` has an empty body — the policy uses
`response-code-only`; branded block pages come in Phase 3.

Every response carries `X-Request-ID`. That is the correlation key the debug console will key on.

## 2. The full gate suite

```bash
ssh root@$LAB_HOST 'cd /opt/rpm-build/lab && ./run-gate3.sh'
```

Expect **10 passed, 0 failed**: the policy-applied assertion, 3 clean requests, 6 attacks.

## 3. Watch it block in real time

```bash
# terminal 1 — security events as JSON
ssh root@$LAB_HOST 'cd /opt/rpm-build/lab && docker compose logs -f appsec-agent' \
  | grep --line-buffered eventName

# terminal 2 — fire an attack
curl -s -o /dev/null "http://$LAB_HOST:8080/item?id=1%27%20OR%20%271%27%3D%271"
```

## 4. Prove it is really the WAF, not nginx

The convincing test is turning the WAF off and watching the same request succeed.

```bash
ssh root@$LAB_HOST
cd /opt/rpm-build/lab

# switch the practice from prevent to detect
sed -i 's/override-mode: prevent/override-mode: detect/' appsec-localconfig/local_policy.yaml
docker compose restart appsec-agent && sleep 45

# same SQLi now returns 200 and is only logged
curl -s -o /dev/null -w '%{http_code}\n' \
  "http://127.0.0.1:8080/search?q=%27%20UNION%20SELECT%20NULL%2Cversion%28%29--"

# put it back
sed -i 's/override-mode: detect/override-mode: prevent/' appsec-localconfig/local_policy.yaml
docker compose restart appsec-agent && sleep 45
./run-gate3.sh
```

### Check the policy is actually enforcing

This is the check that cost most of gate 3. A policy can parse successfully and never apply.

```bash
ssh root@$LAB_HOST 'docker exec rpm-lab-agent cpnano -s' | head -9
```

`Last policy update` must be a timestamp. If it says `None`, the WAF is **not** protecting
anything regardless of what `Policy load status` claims. See `docs/adr/0010`.

## 5. Run it on your own machine

Needs **amd64 Linux with Docker** — open-appsec publishes no arm64 agent, so an Apple Silicon Mac
cannot run this natively.

```bash
git clone <this repo> && cd rpm_improved

# build the proxy: compiles the attachment against stock nginx (~10 min on 2 cores)
docker build \
  --build-arg NGINX_VERSION=1.30.4 \
  --build-arg ATTACHMENT_SHA=4c88f6389e301fd1958b0448f0e0ce01888a20c5 \
  -t rpm-proxy:dev proxy/

# gate 1: does the module load on this nginx?
./scripts/verify-attachment.sh rpm-proxy:dev

# gate 1b: does nginx refuse a module built for a different patch release?
./scripts/test-version-guard.sh

# gates 2-4
cd deploy/lab && mkdir -p appsec-config appsec-data appsec-logs
docker compose up -d && sleep 60 && ./run-gate3.sh
```

## Notes

- **Port 8080 is open to the internet** on this host. Docker publishes ports through the
  `DOCKER-USER`/forward path, which bypasses `ufw`'s input rules — the same reason
  `cs-firewall-bouncer` needs a forward hook (ADR-008). To restrict it, bind the published port to
  localhost (`"127.0.0.1:8080:80"`) and reach it over an SSH tunnel:
  `ssh -L 8080:127.0.0.1:8080 root@$LAB_HOST`.
- The agent takes roughly 45-60 seconds after start before the policy is in force. Testing earlier
  gives false passes.
- Anti-bot, OpenAPI schema validation, intrusion prevention and file security are **Premium
  Edition** features upstream and are disabled in this policy.
