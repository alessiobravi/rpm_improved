# API reference

`/api/v1`, JSON in and out.

This file is the narrative: how to authenticate, what the shapes look
like, and the endpoints worth a worked example. It is **not** a
complete index — for that see **[ENDPOINTS.md](ENDPOINTS.md)**, which
is generated from the route table and therefore cannot drift, and
**[ENVIRONMENT.md](ENVIRONMENT.md)** for every variable the service
reads.

A few endpoints are deliberately **not** under `/api/v1` and are
reachable without signing in —
the status page, the unblock form and the ACME challenge path — because each
has to work for someone who cannot sign in. They are listed under
[Public endpoints](#public-endpoints) and are off unless switched on.

To run without the built-in interface, set `RPM_UI_ENABLED=false`. The API is
unchanged; every non-API path then returns 404, leaving them free for your own
front end on the same origin.

---

## Authentication

Two ways in. Use the second for anything that is not a browser.

### Session cookie — browsers

```http
POST /api/v1/auth/login
Content-Type: application/json
X-RPM-CSRF: 1

{"email": "you@example.net", "password": "…"}
```

Sets an `HttpOnly`, `SameSite=Lax` cookie. **Every mutating request must carry
`X-RPM-CSRF: 1`.** The value is irrelevant; its presence is the point. A
browser will not attach a custom header to a cross-site form post, so combined
with `SameSite=Lax` that is enough to stop one.

### Bearer token — everything else

```bash
docker exec rpm-core rpm-core token new my-frontend --scopes read,write --days 365
```

```http
GET /api/v1/hosts
Authorization: Bearer rpm_xxxxxxxxxxxxxxxxxxxxxxxx
```

No CSRF header needed, and it is not expected: a bearer token is not sent
automatically by a browser, so there is no cross-site request to defend
against.

| Scope | Grants |
|---|---|
| `read` | every `GET` |
| `write` | `POST`, `PUT`, `PATCH`, `DELETE` |
| `apply` | `POST /apply` — rolling changes out to nodes |

Grant `apply` separately. It is the only scope that changes what live traffic
hits.

Tokens are stored as a SHA-256 hash with an 8-character prefix kept for
identification. A lost token is replaced, never recovered.

```
rpm-core token list
rpm-core token revoke my-frontend     # effective immediately
```

### Errors

```json
{"error": "force SSL needs a certificate"}
```

| Code | Means |
|---|---|
| 400 | The request is wrong. The message says how |
| 401 | Not authenticated, or the token is invalid |
| 403 | Authenticated but not allowed: missing scope, missing CSRF header, or a password change is due |
| 404 | No such object, **or** the API is headless and you asked for a UI path |
| 409 | Already exists |
| 501 | A feature is not configured — passkeys without `RPM_WEBAUTHN_RPID`, for instance |

Messages are written for the person reading them. A constraint violation is
translated before it leaves the process.

---

## Session

| Method | Path | Notes |
|---|---|---|
| `GET` | `/auth/state` | The only endpoint a signed-out browser needs |
| `POST` | `/auth/bootstrap` | First administrator. 409 once one exists |
| `POST` | `/auth/login` | Returns `mfa_required` and `must_change_password` |
| `POST` | `/auth/totp` | Second factor |
| `POST` | `/auth/logout` | |
| `GET` | `/auth/me` | |
| `POST` | `/auth/password` | Ends **every** session including this one |
| `POST` | `/auth/totp/enrol` · `/auth/totp/confirm` | |
| `GET` | `/auth/passkeys` | |
| `POST` | `/auth/passkeys/register/begin` | |
| `POST` | `/auth/passkeys/register/finish` | |
| `DELETE` | `/auth/passkeys/{id}` | |
| `POST` | `/auth/passkey/login/begin` | Open; discoverable credentials |
| `POST` | `/auth/passkey/login/finish` | |
| `GET` · `PUT` | `/auth/profile` | name, email, phone, and this person's preferences |

`/auth/profile` also carries two preferences that belong to the person rather
than to the fleet: `show_tips`, and `window_prefs` — where they have dragged
the floating windows, as `{"<window>": [x, y]}`. Sending one on its own
changes only that: a moved window is not an edit to an identity. A token has
no profile, so these need a session.

Wrong password and unknown account return **byte-identical** responses. The
panel cannot be used to find out who has an account.

While `must_change_password` is set, every endpoint except `/auth/me` and
`/auth/password` returns 403. That is enforced by the API, not only by the
interface.

---

## Proxy hosts

| Method | Path |
|---|---|
| `GET` | `/hosts` |
| `GET` | `/hosts/{id}` |
| `POST` | `/hosts` |
| `PUT` | `/hosts/{id}` |
| `PATCH` | `/hosts/{id}` |
| `DELETE` | `/hosts/{id}` |

```json
{
  "domains": ["example.net", "www.example.net"],
  "scheme": "http",
  "listen_port": 80,
  "backends": [
    {"host": "10.0.0.11", "port": 8080, "weight": 3},
    {"host": "10.0.0.12", "port": 8080, "weight": 1},
    {"host": "10.0.0.13", "port": 8080, "backup": true}
  ],
  "balance_method": "round_robin",
  "max_fails": 3,
  "fail_timeout_s": 10,
  "certificate_id": 4,
  "access_list_id": 2,
  "waf_profile_id": 1,
  "crowdsec_enabled": true,
  "ssl_forced": true,
  "http2_support": true,
  "hsts_enabled": true,
  "websockets": true,
  "enabled": true
}
```

`balance_method`: `round_robin` · `least_conn` · `ip_hash` · `hash`.
Per backend: `weight`, `backup`, `down`.

`crowdsec_enabled` turns reputation checking off for **this site alone**. It
narrows the fleet setting and never widens it: a host cannot switch CrowdSec
on when the fleet has it off, and asking for that is silently ineffective
rather than an error, because the fleet setting is the one that decides
whether any of it runs. Omitting the field leaves it as it was.

The case it exists for is a site behind a CDN, whose egress addresses
collect bans earned by other people's traffic. Turning CrowdSec off for the
fleet to rescue that one site is how every other site stops being protected.

**Unknown fields are rejected.** A misspelled key is an error, not a silent
no-op — otherwise the setting you thought you changed never changed, and you
find out in production.

Validation refuses what the database would accept but nginx would not:
`ssl_forced` without a certificate, HSTS without TLS, a port outside 1–65535.

---

## Certificates

| Method | Path | |
|---|---|---|
| `GET` | `/certificates` | Includes `days_left` and `host_count` |
| `POST` | `/certificates/upload` | Your own PEM |
| `POST` | `/certificates/request` | Ask a CA for one |
| `POST` | `/certificates/{id}/renew` | Force a renewal now |
| `GET` | `/certificates/{id}/attempts` | Every attempt, with the full transcript |
| `DELETE` | `/certificates/{id}` | Refused while a host uses it |

```json
{"nice_name": "example.net", "cert_pem": "-----BEGIN…", "chain_pem": "…", "key_pem": "…"}
```

An upload is checked before it is stored: the PEM must parse, the private key
must match the certificate's public key, and the certificate must not have
expired. Domains, issuer, serial and expiry are read from the certificate
rather than taken on trust. A mismatched key accepted here would fail at reload
on every node at once, long after the person who uploaded it had moved on.

### Asking a CA

```json
{"nice_name": "example.net", "domains": ["example.net", "www.example.net"],
 "staging": true, "dns_provider_id": null}
```

Issuance runs in the background and answers immediately: an order takes tens
of seconds at best and can take minutes, and holding a request open for it
means a proxy timeout mid-order, which leaves the CA believing one thing and
this database another. Poll `/certificates/{id}/attempts` for the transcript.

**Rehearse against staging first.** `"staging": true` uses Let's Encrypt's
staging directory — untrusted certificates, far looser rate limits. A staging
result is deliberately never stored as material: it would be served to real
visitors and fail validation for every one of them.

Without `dns_provider_id` the challenge is HTTP-01, which needs each domain to
resolve to a proxy in this fleet with port 80 reachable. With one, the whole
order uses DNS-01 — required for a wildcard, and the only option when port 80
is not reachable from the internet.

A fresh key is generated per issuance: reusing one across renewals means a key
compromise is not bounded by the certificate's lifetime.

---

## Access lists

| Method | Path |
|---|---|
| `GET` | `/access-lists` |
| `POST` | `/access-lists` |
| `PUT` | `/access-lists/{id}` |
| `DELETE` | `/access-lists/{id}` |

```json
{
  "name": "office only",
  "satisfy_any": true,
  "pass_auth": false,
  "rules": [
    {"directive": "allow", "address": "203.0.113.0/24"},
    {"directive": "deny",  "address": "all"}
  ],
  "users": [{"username": "alice", "password": "…"}]
}
```

- `satisfy_any`: either the address rule **or** the password is enough.
  `false` requires both.
- `pass_auth: false` strips `Authorization` before proxying, so the upstream
  never sees the credentials used to get past the gate.
- Passwords are hashed server-side with bcrypt. `GET` never returns them — not
  even to their owner. A user sent without a password keeps the one it has.
- A list with no rules and no users is rejected: it would allow everyone, which
  is the same as not having one.

---

## Redirections, 404 hosts, streams

| Method | Path |
|---|---|
| `GET` `POST` | `/redirects` |
| `PUT` `DELETE` | `/redirects/{id}` |
| `GET` `POST` | `/streams` |
| `PUT` `DELETE` | `/streams/{id}` |

Streams forward TCP, UDP or both; at least one is required.

---

## Fleet and rollout

| Method | Path | |
|---|---|---|
| `GET` | `/nodes` | Queried concurrently; one slow node does not stall the page |
| `GET` | `/revisions` | `?limit=` |
| `POST` | `/apply` | Requires the `apply` scope |

`/nodes` reports whether each node is `reachable`, which revision it is
serving, and whether what is on disk still matches. A node that answers
is not a node running what you think it is, which is what drift is for.

```json
{
  "revision": 7,
  "sha256": "3f2a…",
  "ok": true,
  "state": "live",
  "nodes": [
    {"node": "edge-1", "stage": "activate", "ok": true,
     "duration_ms": 5132}
  ]
}
```

`stage` names where it got to: `stage` · `validate` · `activate` ·
`rolled_back`. A rollback always reports `rolled_back`, never the stage that
preceded it — hiding that would hide the thing worth knowing.

Changes written through the API are **not live** until `/apply`. An apply that
fails validation changes nothing, on any node.

---

## Placements — one site on several proxies

| Method | Path | |
|---|---|---|
| `GET` | `/hosts/{id}/placements` | Where a site lives, with drift per node |
| `PUT` | `/hosts/{id}/placements` | `{"node_ids":[1,2]}` |
| `POST` | `/hosts/{id}/move` | `{"from_node_id":1,"to_node_id":2}` |
| `POST` | `/placements/{id}/drain` | Out of DNS, still serving what it has |
| `POST` | `/placements/{id}/resume` | |
| `GET` | `/capacity` | Sites per proxy, drift counts, share |

A host must keep at least one placement, and the last one still in DNS
cannot be drained. Both are refused with the reason. Drain is the reversible
operation; removing a placement loses its configuration.

Security belongs to the **site**, never the placement: one profile, one set
of rules, applied to every proxy. A site cannot be strict on one and open on
another.

---

## Protection — intent against fact

| Method | Path |
|---|---|
| `GET` | `/protection` |

For each host: the mode it is **set** to, and the mode each node serving it
**actually reports** from its policy file.

```json
{"host_id": 2, "domain": "example.net", "intended": "prevent-learn",
 "observed": {"edge-a": "prevent-learn", "edge-b": "detect"},
 "agrees": false, "unknown": false}
```

`unknown` is distinct from `agrees: false`. "I could not read the node" and
"the node disagrees" are different problems.

---

## WAF profiles, exceptions and presets

| Method | Path | |
|---|---|---|
| `GET` | `/waf-profiles` | With a live host count |
| `POST` | `/waf-profiles` | A description is required |
| `PUT` | `/waf-profiles/{id}` | A description is required |
| `DELETE` | `/waf-profiles/{id}` | Refused while hosts use it, or if default |
| `GET` | `/waf-profiles/{id}/impact?mode=` | What a change would do, before saving |
| `GET` `POST` | `/exceptions` | |
| `PUT` `DELETE` | `/exceptions/{id}` | |
| `GET` | `/waf-presets` | The shipped catalogue, with each one's trade-off |

An exception with no conditions is refused: it would match every request and
switch protection off while the panel still showed the host protected.

Exceptions attach to the policy's **default** and are scoped by a `hostName`
condition. A `specific-rules` entry accepts an `exceptions:` key and silently
ignores it — see ADR-010.

---

## Attacks

| Method | Path | |
|---|---|---|
| `GET` | `/events` | `?host_id=` `?source_ip=` `?event_id=` `?action=` `?internal=true` |
| `GET` | `/events/daily` | `?days=` — counts per day, plus the days configuration changed |

A blocked visitor's response carries **`X-Event-ID`**. Pass it as `event_id`
to get the exact request, the payload, and the rule that fired.

per day" a measure of how often you deploy.

---

## CrowdSec

| Method | Path | |
|---|---|---|
| `GET` | `/crowdsec/status` | Read and write probed separately |
| `GET` | `/crowdsec/decisions` | `?q=` over address, scenario and origin |
| `POST` | `/crowdsec/ban` | `{"value","duration","reason"}` — a reason is required |
| `POST` | `/crowdsec/unban` | |
| `GET` | `/crowdsec/blocklist` | `text/plain`, one per line, for a firewall |

Remediation is **in the reverse proxy, not the firewall**. njs polls the
decisions into a shared dictionary and each host's location block carries
`if ($cs_ban) { return 403; }`. Nothing is written to iptables or nftables,
so a ban applies to HTTP traffic through this proxy and to nothing else.
That is also why it can be switched off per host — see `crowdsec_enabled`
on the proxy host object.

Banning an allowlisted address is refused: the bouncer would ignore it, so
accepting would report a block that never happens. The blocklist filters
allowlisted entries out at source, and returns 503 with `Retry-After` when
the data is unavailable — so a consumer keeps its previous list rather than
replacing it with nothing.

---

## Health, settings and GeoIP

| Method | Path | |
|---|---|---|
| `GET` | `/health-checks` | Backend status and DNS state per host |
| `GET` `PUT` | `/settings` | Global allowlist, trusted proxies |
| `GET` `POST` `DELETE` | `/geoip` | The country database; upload is validated |

`trusted_proxies` cannot be `0.0.0.0/0`: any client could then claim any
address, and every address rule, country rule and ban becomes a suggestion.

DNS state is `ok`, `partial`, `elsewhere`, `missing` or `unknown`. `partial`
is its own state — with round-robin, some records on the fleet and some
elsewhere is exactly how a half-finished migration looks.

---

## Notifications

| Method | Path | |
|---|---|---|
| `GET` `POST` | `/notifications` | |
| `PUT` `DELETE` | `/notifications/{id}` | |
| `POST` | `/notifications/{id}/test` | Sends one now |

Webhooks are signed with `X-RPM-Signature: sha256=…` over the body when a
secret is set. The secret is never returned, only whether one exists.

**Email is not implemented.** A target can be created; sending fails with
"this alert was NOT sent". An expiry alert that silently goes nowhere is
worse than no alert.

---

## People and roles

| Method | Path | |
|---|---|---|
| `GET` | `/roles` | The three roles, each described |
| `GET` `POST` | `/users` | |
| `PUT` | `/users/{id}/roles` | |
| `POST` | `/users/{id}/disable` | |
| `POST` | `/users/{id}/enable` | |
| `PUT` | `/users/{id}/platform-owner` | Platform owners only |

`owner` · `operator` · `viewer`. An owner runs the tenant, including its
people; an operator changes and applies configuration and manages
protection, bans and settings, but not accounts; a viewer reads.

`admin` was retired in favour of `owner`. Existing accounts migrate on
upgrade and nothing offers the old name — the role list used to be a
literal in the handler and went on offering `admin` for a release after
it stopped granting anything.

The last owner cannot be demoted or disabled, nobody can disable their
own account, and the last platform owner cannot stand down: an
installation with none could not be administered.

**The platform-owner flag is not a role.** It is held by a person, and
it is what separates running the installation from running one customer.
The first account ever created gets it; there is no other way to obtain
it on a fresh installation.

### What a tenant may use

| Method | Path | |
|---|---|---|
| `GET` | `/capabilities` | What this installation can do |
| `GET` | `/entitlements` | What my tenant may use |
| `GET` `PUT` | `/tenants/{id}/capabilities` | Platform owners only |
| `GET` `PUT` | `/tenants/{id}/engines` | Platform owners only |

A capability is not a permission: it says whether the *tenant* is
allowed to have something at all. Withdrawing one a live site uses is
refused with `409` and names the sites. See [TENANCY.md](TENANCY.md).

**An API token is weaker than any person.** `write` scope creates hosts and
applies; exceptions, profiles, settings and users are refused outright,
because those change what protection means or who can log in. Anything
shared by every tenant on the installation — the GeoIP database, the
blocklists, the CrowdSec enrolment, backups, updates, and what a tenant
may use — is refused to a token whatever its scope, because no token
belongs to the installation rather than to a tenant.

---

## Export and import

| Method | Path | |
|---|---|---|
| `GET` | `/export` | Configuration as JSON |
| `POST` | `/import/plan` | What would change. Changes nothing |
| `POST` | `/import/apply` | Carries it out |

No secrets, ever: no private keys, password hashes, webhook secrets or API
tokens. The file lists what it left out.

Plan first, apply second. An import that applies the moment you upload it is
one nobody dares run against a live fleet.

---

## Dashboard and audit

| Method | Path | |
|---|---|---|
| `GET` | `/dashboard` | Counts plus a `watch` list, each entry a filter |
| `GET` | `/audit` | `?limit=` (max 500) |
| `GET` | `/health` | Open. Liveness only — it does not check the database |

Every write records who did it, against what, with a detail line. The audit log
is the one record that survives a rollback.

---

## Traffic shaping

Part of a host, under `traffic`. Omit it entirely and whatever is stored is
left alone; send `{"enabled": false}` to switch shaping off. `null` means
*leave alone*, not *remove* — a partial update must not wipe settings it
never mentioned.

```json
{
  "traffic": {
    "enabled": true,
    "max_connections": 200,
    "connections_per_ip": 10,
    "rate_kbps": 512,
    "burst_kb": 2048,
    "requests_per_second": 50,
    "request_burst": 100,
    "request_nodelay": false
  }
}
```

Reading a host back adds `peak_kbps_per_node`: `rate_kbps x max_connections`,
or `0` when the two do not add up to a ceiling.

**`rate_kbps` alone is not a bandwidth cap.** nginx limits per connection, so
a hundred visitors at 512 KB/s is 50 MB/s. A cap needs `max_connections` as
well. Each proxy enforces independently, so a fleet of N proxies serving one
host can reach N times the ceiling.

Refusals answer **429** with the styled error page, not 503.

---

## Cache profiles

| Method | Path |
|---|---|
| `GET` `POST` | `/cache-profiles` |
| `PUT` `DELETE` | `/cache-profiles/{id}` |

```json
{"name": "static-long", "valid_200_s": 86400, "stale_while_revalidate": true}
```

The name becomes an nginx zone name, so it may contain only lowercase
letters, digits, underscore and hyphen. A profile still in use cannot be
deleted. Attach one with `cache_profile_id` on a host.

---

## DNS providers — for DNS-01 and wildcards

| Method | Path |
|---|---|
| `GET` | `/dns-providers` |
| `GET` | `/dns-providers/kinds` |
| `POST` | `/dns-providers` |
| `PUT` `DELETE` | `/dns-providers/{id}` |
| `POST` | `/dns-providers/{id}/test` |

`kinds` describes every provider and its fields, so a front end can build the
credential form without knowing anything about providers. Today: `cloudflare`,
`rfc2136`, `webhook`.

```json
{"name": "our DNS", "kind": "rfc2136",
 "settings": {"nameserver": "ns1.example.net:53", "zone": "example.net",
              "tsig_key": "acme", "tsig_secret": "…"}}
```

**Settings are never returned.** The list reports `has_secret` and the field
names, nothing more. Sending a field empty on update keeps the stored value,
so a form showing "set" can be saved without wiping the credential.

`test` publishes a real `_acme-challenge` record for a domain you name,
waits for every authoritative nameserver to serve it, and removes it. Worth
calling before you rely on it: the alternative is finding out at renewal.

Attach one to a certificate with `dns_provider_id`. Without one, a wildcard
order is refused and says why.

---

## Uptime, outages and usage

| Method | Path |
|---|---|
| `GET` | `/uptime?days=30&host={id}` |
| `GET` | `/outages?days=30` |
| `GET` | `/usage.csv?days=31` |
| `GET` | `/conflicts` |

`uptime` returns one row per day. `percent` is **null** where nothing was
sampled — a day that was never checked is not a day that was up.

`usage.csv` is CSV, not JSON, because what people do with it is put it in a
spreadsheet: day, host id, host, requests, attacks blocked, attacks detected,
uptime checks, failures, percent.

`conflicts` lists domains claimed by more than one enabled host. nginx serves
the first and silently ignores the rest, so the others look configured,
report healthy and never serve a request.

---

## Unblock requests

| Method | Path |
|---|---|
| `GET` | `/unblock-requests` |
| `POST` | `/unblock-requests/{id}/decide` |

`state` filters the list: `open` (the default), `granted`, `refused` or `all`.

```json
{"state": "granted"}
```

`granted` removes the CrowdSec decision for that address. The response carries
`lifted`; if the decision was recorded but lifting failed, `lifted` is false
and `warning` says why — being told "granted" while the person is still
blocked reads as the feature being broken.

Each row carries `still_banned`, so a request that no longer needs a decision
is obvious.

---

## Organisations

| Method | Path |
|---|---|
| `GET` `POST` | `/organisations` |

**Platform owner only** — a different thing from an owner, who owns one
organisation. An email address identifies one person across the whole system.

A platform owner may act inside another organisation by sending
`X-RPM-Organisation: <slug>` on any request. Anyone else sending it is
refused.

---

## Saved views

| Method | Path |
|---|---|
| `GET` | `/views?screen=attacks` |
| `POST` | `/views` |
| `DELETE` | `/views/{id}` |

```json
{"screen": "attacks", "name": "Italy, blocked", "query": {"country": "IT"}}
```

Per person, not per organisation. Saving the same name twice on the same
screen updates rather than creating a duplicate, matched without regard to
case. An API token has no person behind it and is refused with that reason.

---

## Snippet validation

| Method | Path |
|---|---|
| `POST` | `/validate-snippet` |

```json
{"scope": "server", "body": "add_header X-Example ok always;"}
```

`scope` is `http`, `server` or `location`. The candidate is wrapped at that
nesting level and run through `nginx -t` on a real node — the only authority,
since the grammar is context-sensitive and the available directives depend on
which modules the build loaded.

Answers `{"ok": true}` or `{"ok": false, "error": "…"}` with nginx's own
output, line number included. `load_module`, `include`, `perl_` and `js_import` are refused before nginx
sees them.

So is any snippet that **closes a block it did not open**. Balanced braces
are not enough: `} server { listen 9999;` has one of each, escapes the
server block, and is valid nginx — so it passed both the brace count and
`nginx -t`, and gave an arbitrary listener ahead of the WAF and TLS. The
rule is that running depth may never go negative. Braces inside quotes,
after a backslash, or in a `#` comment are text.

The same checks run on **save**, not only here — a check only one caller
performs is a check nobody hostile performs.

An unreachable node reports that it could not check — never that the snippet
is fine.

---

## Live updates

| Method | Path |
|---|---|
| `GET` | `/stream` |

Server-sent events. Small notices, not a data feed: a busy fleet emits
thousands of attack events a minute and no screen can use them.

```
data: {"kind":"apply","payload":{"state":"live","revision":84},"at":"…"}
```

`kind` is `apply`, `hosts` or `unblock`. Treat a notice as "something changed,
refetch", not as the change itself. A comment arrives every 25 seconds to hold
the connection open past proxy idle timeouts.

---

## Single sign-on

| Method | Path |
|---|---|
| `GET` | `/auth/oidc/status` |
| `GET` | `/auth/oidc/start` |
| `GET` | `/auth/oidc/callback` |

`status` says whether to offer the button. `start` is a **browser redirect**,
not an XHR — an XHR cannot follow a redirect to another origin and fails in a
way that looks like the provider being down.

Authorization Code with PKCE. The state is single-use and bound to a cookie in
the browser that started it; a nonce is checked inside the ID token. On
failure the browser is sent to `/?oidc_error=…`.

---

## About

| Method | Path |
|---|---|
| `GET` | `/about` |

Public. Name, author, version, licence and the full attribution text. Carries
`brand_name`, `brand_tagline` and `brand_logo_url` when white-labelling is
configured; the attribution is always present and cannot be switched off.

---

## Public endpoints

Not under `/api/v1`, and reachable without signing in — each has to work for
someone who cannot. All are off unless switched on.

| Method | Path | Switch |
|---|---|---|
| `GET` | `/status` · `/status.json` | `RPM_STATUS_PAGE=true` |
| `GET` `POST` | `/unblock` | `RPM_UNBLOCK_FORM=true` |
| `GET` | `/.well-known/acme-challenge/{token}` | always, while an order is open |

The status page shows only hosts whose own `status_public` flag is set, and
only up, down or unknown with a 30-day percentage — never a backend, a node
name, or why a check failed.

The unblock form records a request. It does not unblock anyone: an
unauthenticated endpoint that removes a security control would be a worse
problem than the one it solves.


---

## Applying, as a reviewed action

An apply reloads every node, and a reload costs a short window where the
requests can pass uninspected (ADR-011). So an apply that would change
nothing is refused rather than performed.

### `GET /api/v1/apply/plan`

What an apply would do, without doing it. Renders the fleet and compares
the digest with the live revision.

```json
{
  "pending": true,
  "digest": "23dcf42c…",
  "live_revision": 71,
  "live_digest": "8d659f61…",
  "changes": [
    {"node": "edge-b", "host": "shop.example.com", "kind": "changed"},
    {"node": "lab",    "host": "old.example.com",  "kind": "removed"}
  ],
  "note": "fleet-wide settings changed; no individual site differs"
}
```

`kind` is `added`, `changed` or `removed`. The digest covers settings,
exceptions, redirections, streams and the GeoIP database as well as
hosts, so `pending` can be true with an empty `changes` list — `note`
says so rather than leaving an empty list looking like nothing to do.

### `POST /api/v1/apply`

```json
{"message": "what this change is for", "force": false}
```

With nothing pending it answers `200` and does nothing:

```json
{"ok": true, "skipped": true, "revision": 71,
 "message": "nothing to apply; the fleet already matches this configuration"}
```

`force: true` applies anyway. It exists for putting a node back in step
after someone edited it by hand, not for routine use.

`GET /api/v1/revisions` returns each revision once, with its per-node
results nested under `nodes` — stage, ok, duration and the
full output. The transcript is kept, not only shown at the moment of
applying.

---

## The request path, as a diagram

| Method | Path | |
|---|---|---|
| `GET` | `/hosts/{id}/flow` | what a request passes through |
| `GET` | `/hosts/{id}/flow/layout` | where the diagram has been arranged |
| `PUT` | `/hosts/{id}/flow/layout` | arrange it |

`/flow` returns the ordered path for one host: the proxies that answer for the
name, the stages a request passes through in the order the configuration
applies them, where each stage can refuse, and where the request ends up —
the pool's backends, and any per-path routes with backends of their own.

```json
{"host": "example.net",
 "frontends": [{"label": "edge-a", "state": "active", "detail": "primary"}],
 "stages": [{"id": "crowdsec", "label": "IP Reputation", "state": "active",
             "refuses": "403"},
            {"id": "waf", "label": "WAF Inspection", "state": "warn",
             "learning": true},
            {"id": "waf", "label": "WAF Inspection", "state": "crit",
             "detail": "no profile — nothing is inspected"}],
 "backends": [{"label": "10.0.0.11:8080", "state": "active", "detail": "weight 1"}],
 "routes": [{"path": "/api", "match": "prefix", "backends": [...]}]}
```

`learning` is set while the engine is still building a model of the site's
traffic — the `-learn` profile modes. The panel draws it above the stage
rather than below, where refusals are, because nothing is refused and
nothing is held up: a copy of what was seen goes into the model.

A stage carries `refuses` only when it is set to turn a request away. That is
the difference the panel draws in colour: where no stage downstream refuses,
malicious traffic is shown reaching the backends, because it does.

The layout is **presentation**, shared by everyone who can see the site. It is
`{"nodes": {"<node id>": [x, y]}}`, is not part of the rendered configuration,
needs no apply, and leaves no revision. Sending `{}` clears it.

---

## Per-path routing

A path routes to its own pool, with the same weighting and failover a
site has. Sent as `locations` on a host, in `POST` and `PUT` alike.

```json
{
  "domains": ["api.example.com"],
  "scheme": "http", "listen_port": 80,
  "backends": [{"host": "10.1.1.5", "port": 8080}],
  "locations": [
    {"path": "/api", "match_type": "prefix",
     "balance_method": "round_robin",
     "backends": [{"host": "10.1.1.6", "port": 3000, "weight": 2},
                  {"host": "10.1.1.7", "port": 3000, "backup": true}]},
    {"path": "/health", "match_type": "exact",
     "backends": [{"host": "10.1.1.8", "port": 3000}]}
  ]
}
```

`match_type` is `prefix` (the default), `exact` or `regex`. The host
detail view returns `locations` in the same shape, so a host read back
can be written straight back.

Refused, with the reason named:

| | |
|---|---|
| `"/"` as a prefix route | It would duplicate the site's own location, which nginx rejects |
| Two routes with the same match | nginx serves the first and ignores the rest |
| A regex containing `{`, `}`, `;` or a newline | It could close its own block — see ADR-016 |
| A pool with no primary | All-backup is "no live upstreams" and will not load |

See ADR-018 for why a route carries a pool rather than a single backend.

---

## Importing from NginxProxyManager

Reads a database dump — `sqlite3 database.sqlite .dump` or `mysqldump`.
No SQL engine is linked into RPM to do it.

### `POST /api/v1/import/npm/plan`

Body is the dump itself (`--data-binary @npm.sql`). Writes nothing.

```json
{
  "counts": {"hosts": 2, "redirects": 1, "streams": 1, "access_lists": 1},
  "conflicts": ["shop.example.com"],
  "result": {"hosts": [...], "notes": [...], "skipped": [...]}
}
```

### `POST /api/v1/import/npm/apply`

Same body. Reports what it created, what it skipped and why, and what
could not come across at all. A host whose name already exists here is
skipped rather than merged.

A host that had force SSL on arrives with force SSL and HSTS **off**,
because NPM's certificates cannot be imported — their private keys live
on the old host's filesystem. The response names those hosts. Full
detail in `docs/IMPORT-FROM-NPM.md`.

---

## Performance history

### `GET /api/v1/nodes/{id}/history?hours=6`

One sample a minute of load, CPU, memory and disk for that proxy.

### `GET /api/v1/perf?hours=48&host=12`

Cache outcomes and latency per host per hour. `host` is optional.

```json
[{"hour": "2026-11-25T18:00:00Z", "proxy_host_id": 12,
  "hits": 29, "misses": 9, "hit_ratio": 0.76,
  "p50_ms_approx": 5, "p95_ms_approx": 9, "p99_ms_approx": 24,
  "requests": 38}]
```

The percentiles are **interpolated from histogram buckets** and are
approximate: a p95 of 400 means "between 250 and 500". Exact
percentiles would mean recording every request.

---

## Client certificate authorities

`GET`, `POST` and `DELETE` on `/api/v1/client-cas`. Uploading one needs
`policy.write`, which an API token can never hold — deciding who may
connect at all is a person's decision. A certificate that is not a CA is
refused by name.

Attach one with `client_ca_id` on a host, with `client_cert_mode` set to
`require` or `optional`. The verified subject reaches the backend as
`X-Client-Verify`, `X-Client-DN` and `X-Client-Serial`, sent on every
request including unverified ones so a backend cannot forget to check.

---

## Updates may not remove protection silently

`PUT /api/v1/hosts/{id}` replaces the whole host, so a body that does
not mention `waf_profile_id` would detach it. That is refused:

```json
{"error": "this would detach WAF profile \"prevent\" and leave
 shop.example.com unprotected; send waf_profile_id to keep it,
 or allow_unprotected: true to confirm"}
```

Send `allow_unprotected: true` when removing protection is meant. The
guard exists because the silent version left a site answering attacks
with `200` while the panel still showed it healthy.

---

## Not yet implemented

Listed so you do not build against something that is not there.

| | |
|---|---|
| Trusted sources | Renders, produces no policy, cannot be verified — deliberately not shipped |
| Backup scheduling | Archives and restores work; scheduling is left to cron or a systemd timer |

Wildcard certificates need a DNS provider configured; with none, a wildcard
order is refused with that reason rather than failing at validation.


---

# Bring your own front end

The API is the product. The interface is just the first client.

```bash
RPM_UI_ENABLED=false
```

`rpm-core` then serves `/api/v1/*` and nothing else. Every other path returns
404, which leaves them free for your front end **on the same origin** — no
CORS, no preflight, and cookies keep working if you want them.


### Get a token

```bash
docker exec rpm-core rpm-core token new my-frontend --scopes read,write --days 365
```

Shown once; only the hash is stored.

```bash
curl -H "Authorization: Bearer rpm_…" https://rpm.example.net/api/v1/hosts
```

| Scope | Grants |
|---|---|
| `read` | every `GET` |
| `write` | create, update, delete |
| `apply` | roll changes out to nodes |

**Grant `apply` separately.** It is the only scope that changes what live
traffic hits. A token without it gets a 403 that names the scopes it does have.

A bearer token is never attached automatically by a browser, so there is no
cross-site request to defend against and **no CSRF header is required** — that
requirement applies to cookie sessions only.

### A host, end to end

```bash
curl -X POST https://rpm.example.net/api/v1/hosts \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
    "domains": ["shop.example.net", "www.shop.example.net"],
    "backends": [
      {"host": "10.0.0.11", "port": 8080, "weight": 3},
      {"host": "10.0.0.12", "port": 8080, "weight": 1}
    ],
    "balance_method": "round_robin",
    "waf_profile_id": 1,
    "certificate_id": 4,
    "ssl_forced": true
  }'

curl -X POST https://rpm.example.net/api/v1/apply \
  -H "Authorization: Bearer $APPLY_TOKEN"
```

Nothing is live until `apply`. An apply that fails validation changes nothing,
on any node.

### Things worth knowing

- **Unknown JSON fields are rejected.** A misspelled key is an error, not a
  silent no-op — otherwise the setting you thought you changed never changed,
  and you find out in production.
- **Errors are written for people.** `{"error":"force SSL needs a certificate"}`,
  not a constraint-violation dump.
- **Validation catches what the database would accept but nginx would not** —
  HSTS without TLS, a port out of range, a certificate whose key does not match.

Full surface, including an explicit list of what is **not** implemented:
**[docs/API.md](API.md)** · Contracts between the parts:
**[docs/ENGINES.md](ENGINES.md)**

---
