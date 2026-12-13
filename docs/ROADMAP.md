# Roadmap

What is done, what is next, and what is deliberately not started. Ordered by
what is expensive to retrofit rather than by what demos well.

Each item has an identifier. They are stable — reference them in issues and
commits.

**Status:** ✅ done and proven · 🟡 partial · ⬜ not started

---

## Shipped

| | Capability |
|---|---|
| ✅ | Stock nginx from distribution packages, with the open-appsec attachment compiled against it |
| ✅ | Render → validate → stage → activate → **prove blocking** → record, with rollback |
| ✅ | A rollout that cannot prove enforcement is rolled back and recorded as failed |
| ✅ | Cached hits are still inspected |
| ✅ | Named, shared WAF profiles |
| ✅ | Load balancing: weights, round robin, least conn, IP hash, backup, out-of-rotation |
| ✅ | Sign-in, TOTP, passkeys, sessions, CSRF, lockout, no account enumeration |
| ✅ | Host-side recovery: `rpm-core user list\|add\|passwd\|mfa-reset` |
| ✅ | Full CRUD API: hosts, access lists, certificates, redirections, streams |
| ✅ | Certificate upload with key-match and expiry validation |
| ✅ | API tokens, scoped read / write / apply |
| ✅ | Headless mode — bring your own front end |
| ✅ | Audit log naming the token, not just "api_key" |
| ✅ | Configuration validated at startup; refuses to start on a bad value |
| ✅ | Every image built from packages, 0 critical / 0 high |

---

## M1 · Placements — one site, several proxies

**The only change that gets harder the longer it waits.** Everything in M5 and
most of M6 hangs off it.

Today a site belongs to exactly one proxy. Round-robin across proxies needs it
on several at once, so the link becomes its own table.

```mermaid
erDiagram
    SITE ||--o{ PLACEMENT : "lives on"
    PROXY ||--o{ PLACEMENT : "hosts"
    SITE { int id string domains int waf_profile_id }
    PLACEMENT { int id string role string fingerprint bool drift bool in_dns }
    PROXY { int id string name string agent_url }
```

| | ID | Item |
|---|---|---|
| ✅ | `M1-1` | Placement model: one site on N proxies, per-proxy remote id and fingerprint |
| ✅ | `M1-2` | Shared security: profile, exceptions, address and country rules defined once, applied to every placement, convergence reported per placement |
| ✅ | `M1-3` | Round-robin DNS: one A/AAAA per active placement, added and removed as placements change |
| ✅ | `M1-4` | **Drain** a placement: out of DNS, let connections bleed off, reload, verify, return |
| ✅ | `M1-5` | Move a site between proxies as a tracked job with rollback |
| ✅ | `M1-6` | Capacity view: sites per proxy, rebalance suggestions |
| ✅ | `M1-7` | Capability negotiation — an old agent is never sent a job type it cannot run |
| ✅ | `M1-8` | Drift detection: the agent reports what is actually on the node; mismatch raises "changed outside the panel" |

> **The rule that makes it safe:** security belongs to the *site*, never the
> placement. A site that blocks on one node and waves traffic through on
> another is the failure mode that makes round-robin dangerous. The schema
> should make it impossible rather than merely discouraged.

> **A bonus:** drain removes the ~5 s reload window entirely. With two
> placements, zero unprotected traffic — which a single node cannot offer at
> any price.

---

## M2 · Certificates, end to end

Issuance, renewal and a dry run work over HTTP-01. DNS-01, wildcards, alerts
and mTLS remain.

| | ID | Item |
|---|---|---|
| ✅ | `M2-1` | ACME over HTTP-01, challenge proxied to the control plane so any node can answer |
| ✅ | `M2-2` | DNS-01 and wildcards: Cloudflare, RFC 2136, webhook. HTTP-01 proven against Let's Encrypt staging with a real public name; DNS-01 against a real BIND |
| ✅ | `M2-3` | Renewal scheduler with backoff and the full transcript. Reads the CA's ARI hint (RFC 9773) and takes whichever is earlier |
| ✅ | `M2-4` | Staging dry-run before touching a rate limit |
| ✅ | `M2-5` | Expiry alerts at 21 / 14 / 7 / 3 / 1 / 0 days, plus node-unreachable, drift and backend-down |
| ✅ | `M2-6` | mTLS: a client CA per host, verify on or optional, and the verified subject passed upstream |

> Silent alerting is worse than none: you believe you are covered.

---

## M3 · Access, addresses and geography

| | ID | Item |
|---|---|---|
| ✅ | `M3-1` | Access lists: rules, basic auth, satisfy-any, pass-auth — verified gating real requests |
| ✅ | `M3-2` | Country rules: block these, or allow only these, per site |
| ✅ | `M3-3` | GeoIP database held centrally, validated on upload, distributed in the bundle |
| ✅ | `M3-4` | A global allowlist no country rule can override |
| ✅ | `M3-5` | Maintenance mode: a holding page for everyone except the allowlist |
| ✅ | `M3-6` | Real-client-address handling, with the whole internet refused as a trusted range |

> Without `M3-6`, every address rule, rate limit and ban is a suggestion when
> something sits in front of the proxy.

---

## M4 · WAF tuning, and two things nobody else does

| | ID | Item |
|---|---|---|
| ✅ | `M4-1` | Per-site exceptions: by parameter, URL, source or protection |
| ✅ | `M4-2` | **Exception presets** — named bundles for known software, switched on per site |
| 🟡 | `M4-3` | Minimum-confidence override per host ✅. Trusted sources NOT shipped — now VERIFIED unusable, see the note |
| ✅ | `M4-4` | Attack event feed with the matched parameter, searchable by incident id |
| ✅ | `M4-5` | Debug by incident id: the blocked visitor receives `X-Event-ID`, which resolves in the feed to the request, payload and rule |
| ✅ | `M4-6` | **WAF mode as actually read on the node**, beside the intended one, with a mismatch flag |
| ✅ | `M4-7` | **Did the change help?** Attacks per day before and after each change |
| ✅ | `M4-8` | Attacks per 1 000 requests, counted in njs; days below 100 requests are left unrated |
| ✅ | `M4-9` | Profile editing, with the hosts a change moves shown before saving |
| ✅ | `M4-10` | Per-host WAF modes actually applied (was a TODO in the policy; see ADR-010) |

> **On `M4-3`, trusted sources:** a `trusted-sources` block renders, produces
> no policy file, and changes nothing observable. It is also not a bypass in
> open-appsec — it reduces indicator weight for sources seen often — so a
> blatant attack from a "trusted" address would still be blocked and the test
> cannot separate "unsupported" from "working as designed". Not shipped: a
> security control that cannot be verified is worse than its absence, because
> it gets relied on. The per-host confidence override, which can be verified,
> is shipped.
>
> **`M4-5` is closed, and an earlier note here was wrong.** A blocked visitor
> DOES receive an identifier: `X-Event-ID`. The first check looked only at
> the body and at a stripped-down response, and concluded the id was not
> exposed. It is, in a header, and it resolves in the attack feed to the
> request, the payload and the rule that fired.
>
> **On `M8-8`:** solved, but not the way the note above predicted. The
> attachment does ignore `response-code-only` and send its 274 KB page —
> what it also does is use nginx's ordinary output chain, so a body
> filter can replace what it wrote. 274,179 bytes became 1,514, with the
> status, the `X-Event-ID` reference and `no-store` intact. The header
> filter is not optional: without it the original `Content-Length` stays
> in the response and a strict client waits for bytes that never arrive.
> See ADR-019.
>
> `M4-6` is the most valuable field in the product. This project has produced
> four separate occasions where something was configured and silently not
> enforcing. Every panel shows what you asked for; none shows what is true.
>
> `M4-7` turns tuning from superstition into evidence. Nobody measures whether
> it helped.

---

## M-fleet · Enrolling a proxy frontend

| | ID | Item |
|---|---|---|
| ✅ | `FLEET-1` | Add a proxy frontend through the panel |
| ⬜ | `FLEET-2` | Agents dial out, so a frontend needs no inbound port |

> **Not built.** The engine is multi-node throughout — placements,
> per-node bundles, drain, drift detection — but a node reaches the
> fleet only by an INSERT someone writes by hand. The API is
> `GET /nodes` and `GET /nodes/{id}/history`; there is no create.
>
> What FLEET-1 needs: an endpoint and a screen that take a name and an
> agent URL, handle the mTLS material rather than assuming somebody
> placed it correctly, and refuse to accept a node that is not
> reachable — enrolling something unreachable and discovering it at the
> next apply is the failure worth designing out.
>
> FLEET-2 is [ADR-013](adr/0013-shared-waf-profiles-and-dial-out-agents.md),
> accepted and unbuilt: the control plane currently connects IN to each
> frontend on 9443, which a host behind NAT cannot accept. Doing
> FLEET-1 first and FLEET-2 after would mean designing enrolment twice,
> so the order matters.


## M-sec · Encryption at rest

| | ID | Item |
|---|---|---|
| ✅ | `SEC-1` | Encrypt private keys and stored credentials in the database |

> **Done.** Values are sealed with AES-256-GCM, each carrying its own
> nonce behind the marker `rpmenc.v1.`, keyed from `DATA_ENCRYPTION_KEY`.
> The columns are listed in `core/internal/store/sealbackfill.go`;
> `SealExisting` migrates rows already stored, so switching the key on
> later does not leave a mixed table. Password hashes are excluded on
> purpose — a hash is already one-way, and sealing it would make a login
> unverifiable without the key.
>
> Next for this milestone: **key rotation**, so a key can be replaced
> without decrypting and re-sealing by hand. Until then, keep the key in
> a different backup from the database — it opens what it sealed.
>
> Also worth adding: a startup line stating which mode is active.
> `deploy/compose.yaml` requires a key, so the documented path is
> encrypted from first boot; running the binary directly without one
> leaves sealing off, which suits development and deserves to say so.

## M5 · CrowdSec

| | ID | Item |
|---|---|---|
| ✅ | `M5-1` | Central LAPI, every proxy sharing one decision set |
| ✅ | `M5-2` | Active bans with scenario and origin, searchable |
| ✅ | `M5-3` | Manual ban by address or range, with duration and a required reason; one-click unban |
| ✅ | `M5-4` | The global allowlist overrides every decision, including ones from scenarios |
| ✅ | `M5-5` | Published blocklist, allowlist-filtered, for a firewall to consume |
| ✅ | `M5-6` | Unblock requests: a public form, an operator queue, and granting lifts the ban |
| ✅ | `M5-7` | Settled: our own njs bouncer, no vendored code at all |
| ✅ | `M5-8` | Reputation checking switchable per site, narrowing the fleet setting |

> **`M5-7` is settled.** The official bouncer is Lua and would have meant
> adding the Lua module plus vendoring three third-party libraries, because
> Alpine packages `resty.string` only for the Lua-bundled flavour. njs is
> already in the image as a distribution package and supports everything
> needed — `js_shared_dict_zone`, `js_periodic`, `js_set` — so the remediation
> is ~190 lines of our own code instead. No sidecar, no vendored Lua, no
> a rebuilt nginx.

---

## M6 · Observability

| | ID | Item |
|---|---|---|
| ✅ | `M6-1` | Backend health per site: status, response time, the actual error in plain words |
| ✅ | `M6-2` | DNS check: ok / partial / elsewhere / missing / unknown |
| ✅ | `M6-3` | Uptime history, outage windows, and an opt-in public status page |
| ✅ | `M6-4` | Per-proxy CPU, load, memory, disk and uptime, live and kept — one sample a minute, charted over six hours |
| ✅ | `M6-5` | Technology detection from one ordinary request: framework, server, generator |
| ✅ | `M6-6` | Notable observations: default pages, directory listings, reachable admin panels |
| ✅ | `M6-7` | Home-page title and generator recorded with each health pass |
| ✅ | `M6-8` | Cache profiles in the interface, shared across hosts, with purge fanned out to every proxy |
| ✅ | `M6-9` | Webhooks with HMAC signing, and email over SMTP with STARTTLS, auth and a test button |

> "CDN in front" matters: it means traffic is bypassing your WAF.

---

## M7 · Interface

| | ID | Item |
|---|---|---|
| ✅ | `M7-1` | Site detail: placements, WAF-as-enforced, certificate, DNS, backend and recent attacks on one page |
| ✅ | `M7-2` | Redirection and stream screens — and the rendering they turned out to be missing |
| ✅ | `M7-3` | Global search across hosts, certificates, access lists and addresses; `/` to open |
| ✅ | `M7-4` | Cache hit ratio and latency percentiles charted, from njs histogram buckets |
| ✅ | `M7-5` | Live notices over SSE: an open screen refetches when the fleet changes |
| ✅ | `M7-6` | Custom snippets checked by a real nginx, at the nesting level they will live at |
| ✅ | `M7-7` | Saved views, per person; saving the same name twice updates rather than duplicating |

---

## M8 · Tenancy, lifecycle, integrations

| | ID | Item |
|---|---|---|
| ✅ | `M8-1` | Per-organisation scoping, enforced from the signed-in user and swept endpoint by endpoint |
| ✅ | `M8-2` | Customer-selectable profiles enforced: without policy.write you may only attach the ones marked selectable |
| ✅ | `M8-3` | Single sign-on: OIDC with PKCE, nonce and group-to-role mapping, verified against Dex |
| ✅ | `M8-4` | White-labelling of name, tagline and logo; attribution is never removable |
| ✅ | `M8-5` | Config as code: export as JSON, diff an import before applying, secrets excluded |
| ✅ | `M8-6` | Import from an NginxProxyManager dump: plan first, then apply. See docs/IMPORT-FROM-NPM.md |
| ✅ | `M8-7` | Usage export as CSV: requests, attacks and uptime per host per day |
| ✅ | `M8-8` | Our page serves every refusal, WAF blocks included — a pair of njs filters replaces the vendor's 274 KB page |

---

## M10 · Backup and restore

The database **is** the control plane: certificate private keys, accounts,
credentials, routing. Everything else is derived and re-rendered.

| | | |
|---|---|---|
| ✅ | `M10-1` | Encrypted archive of the whole database, AES-256-GCM with an Argon2id key |
| ✅ | `M10-2` | Plaintext header: format, time, version, schema, row counts — identify an archive without unlocking it |
| ✅ | `M10-3` | Completion marker, so a truncated file fails rather than restoring halfway |
| ✅ | `M10-4` | Restore refuses a newer schema, and refuses a populated database without `--force` |
| ✅ | `M10-5` | Proven by destroying the lab database and rebuilding from the archive |
| ✅ | `M10-6` | Scheduling and retention, with the passphrase still out of the database |

---

## M41 · Nine checks that had stopped running

| | | |
|---|---|---|
| ✅ | `M41-1` | The suite says when a section was skipped, in the total |
| ✅ | `M41-2` | TLS, mTLS and backend-pool coverage reaches the fleet again |
| ✅ | `M41-3` | "certificate is trusted" no longer passes when nothing answers |
| ✅ | `M41-4` | The WAF block page carries the logo |
| ✅ | `M41-5` | Apply says what it is applying, and offers the trial as a button |
| ✅ | `M41-6` | Revisions newest first, with who applied and what went in |
| ✅ | `M41-7` | Draining no longer claims to change DNS |

### Lost coverage looked exactly like success

The suite reported `185 passed, 0 failed`. It had been 194. Nine
checks — TLS, mTLS, backend pools, session affinity, HSTS, the
request id — were not failing; they were not running, because
`have_pub` could not reach the fleet over HTTPS and each section
printed `skip` and moved on. Three lines of scrollback above a green
total.

Nothing published 443 on the host, and the committed compose never
had. The lab now publishes 443 and 80 on **loopback only** and the
suite resolves the public name there: Docker publishes through
DOCKER-USER and never consults ufw, so binding these to 0.0.0.0
would have put the lab on the internet regardless of the firewall.

The tally now ends `N passed, M failed, K section(s) skipped — each
says above what it needs` whenever anything was skipped, and each
skip prints what it is waiting for. A number that cannot distinguish
"everything passed" from "most of it did not run" is not a test
result.

### A check that could not fail

`certificate is trusted` compared curl's `ssl_verify_result` against
0 — and curl reports 0 when it never reached a certificate at all.
The check passed whenever the connection failed, which is the same
defect as the skip: a green light for an absence. It asserts the
status code alongside it now.

### The block page is ours, and now looks it

A WAF refusal never reaches nginx's error_page chain: the attachment
finalises the request inside its own module and writes a 274 KB
vendor page. An njs body filter replaces it, which is why that page
alone had no logo — it is built in JavaScript, not by the Go error
page code. It has one now, inline and ASCII-only, because that file
is byte-counted for Content-Length.

### Draining never touched DNS

The copy said it took a proxy out of DNS. There is no DNS
integration: `in_dns` is a bookkeeping flag, the node keeps serving,
and the panel only refuses to drain the last one. Saying otherwise
told an operator a record had been withdrawn when it had not.

---

## M40 · Zabbix, and the Arctic

| | | |
|---|---|---|
| ✅ | `M40-1` | A Zabbix kit: template, collector, agent fragment, read-only role |
| ✅ | `M40-2` | The map no longer smears Russia across the Arctic |

### What the kit watches

Sixteen fleet items and five per discovered site, with fourteen triggers.
The things worth hearing about are the ones that are invisible from
outside: configuration staged and never applied, a proxy that is up
and answering but no longer *enforcing*, a certificate whose renewal
has been erroring for a week, a backup that has never once run, and a
site being hit harder than its neighbours.

It reads the database through a role granted individual columns, not
the API. Monitoring through the API would need a token that can read
everything the panel shows — certificate bodies and credentials
included — stored in plain text on the monitoring host. A monitoring
integration should not be the most privileged credential in the
deployment.

Both halves of that are tested against a real database: that it can
read what it needs, and that it is refused `cert_pem`, `key_ref`,
tokens, session rows, password hashes, SMTP and CrowdSec credentials,
the GeoIP body, request URIs and the contact details on an unblock
request. Default privileges are revoked, so a table from a later
migration is unreadable until somebody grants it on purpose.

A counter it cannot read reports `-1` and alarms, never a reassuring
`0`: a monitoring system that cannot see must not say "nothing wrong"
in the same words it uses when there is nothing wrong.

### The Arctic band

Four rings cross the antimeridian — Russia twice, Fiji, Antarctica.
Their longitudes arrive as 179, -179, and projected flat that is a
line straight back across the whole map: the band smeared across the
top of the world. They are unwrapped now so a ring keeps going the
way it actually goes, and anything running past an edge is drawn
again one world over so the far side appears where it belongs. The
viewport clips the rest.

---

## M39 · A real map, and alerts that arrive

| | | |
|---|---|---|
| ✅ | `M39-1` | Natural Earth outlines, zoom and pan, click a country for its attacks |
| ✅ | `M39-2` | The unblock form is rate limited, expires, and tells somebody |
| ✅ | `M39-3` | A per-site attack-rate alert, on its own tab, with a slider |
| ✅ | `M39-4` | `rpm-improved` is explained as an origin, not a list |
| ✅ | `M39-5` | One tips preference, on the account rather than the browser |

### I deleted 415 lines of the stylesheet

Rewriting the map's CSS, the replacement was bounded by searching
forward for `.sw{` — the legend swatch. That class had been renamed
to `.lgd` an hour earlier, so the search ran on and matched the
toggle switch five hundred lines further down, taking everything
between with it. `.main{margin-left:var(--nav)}` went with it, which
is why every page rendered underneath the navigation.

Two things made it possible and both are fixed. An open-ended
`index()` as a delete boundary now asserts the span is short enough
to be the thing intended, so a runaway match fails loudly. And the
search was for a name that had just been renamed — the rename is
exactly what made the old name dangerous.

### The map draws real geography

Natural Earth 1:110m, public domain, projected at generation time
into the viewBox so the browser does no projection work. 175
countries keyed by ISO alpha-2, which is what the attack data is
keyed by, so a country that attacked is filled by what happened to
its traffic rather than only dotted.

Zoom is a viewBox change rather than a CSS transform, so hit areas
scale with it and `vector-effect` keeps arcs one pixel wide at any
depth. Clicking a country or its arc lists the attacks behind it,
fetched rather than filtered from the live feed: the feed holds only
what arrived since the page opened, so filtering locally would show
an empty list under a country the map says has two hundred.

### The unblock form had no bounds at all

One open request per address stopped duplicates, and nothing else.
A closed request freed the slot immediately, so the same address
could file again forever. It now has a cap of five an hour that
counts refused attempts too — counting only successes would let
somebody at the limit keep trying for free — a five-day expiry that
lapses what nobody answered, and an alert so the queue is not only
seen by whoever thinks to look. One alert a day however many arrive:
a form that can flood an inbox is a form that gets ignored.

### An alert for a site being hit

A hundred attacks a minute at one site is an incident; spread over a
fleet it is a Tuesday, and the fleet-wide number cannot tell the
difference. Per-site, off by default, counted over the last full
minute rather than an average because a five-minute mean hides a
thirty-second flood, and at most one alert per site every fifteen
minutes.

---

## M38 · A gap analysis, and the docked diagram

Every distinct request in the history was re-read — 112 of them — and
each checked against the code rather than against memory. Four were
genuinely unfinished.

| | | |
|---|---|---|
| ✅ | `M38-1` | The docked diagram spans the work area, pinned above the editor |
| ✅ | `M38-2` | CrowdSec and this panel's own lists are separate screens |
| ✅ | `M38-3` | GeoIP is its own screen, and says what its two dates mean |
| ✅ | `M38-4` | Disabling hosts in bulk asks first, as disabling one already did |

### Why the diagram kept coming back

Asked for four times, and three fixes missed it, because every one of
them edited the diagram's own CSS. The diagram was never the problem.
It lived inside `.main`, and `.main` carries `margin-right:var(--dw)`
whenever a drawer is open — so `width:100%` meant 100% of the ~490px
strip left beside the editor. Sticky positioning cannot leave that
box. It is `position:fixed` from the nav's right edge to the window's
now, which is the only way to span the area while an editor sits
underneath.

The lesson is narrower than "read the CSS": a width that looks wrong
is as likely to be the container's as the element's, and three
rounds were spent re-reading the element.

### The bulk path was the unguarded one

Disabling a single host opened a confirmation. Disabling twelve from
the selection bar did not — the path that can take a fleet down in
one click was the one that never asked. It now lists exactly which
sites stop being served.

### Verified complete, not rebuilt

Traffic shaping per vHost, weighted backends with session affinity,
backend health probes, branded error pages, per-object statistics
with charts, GeoIP auto-refresh, passkeys, certificate ageing: all
present and left alone.

---

## M37 · Watching it happen

| | | |
|---|---|---|
| ✅ | `M37-1` | A live monitor: attacks as they arrive, pushed not polled |
| ✅ | `M37-2` | Where they come from, by country, on a map |
| ✅ | `M37-3` | Protection shown as a scale rather than three colours of one sign |
| ✅ | `M37-4` | Every select styled; the country picker searches all 249 |
| ✅ | `M37-5` | Page titles come from the menu, with its icon and colour |
| ✅ | `M37-6` | Row actions share one icon set across every list |

### The event pipeline had been dead for fifteen hours

The last stored attack was the previous evening. The panel had no
`RPM_EVENTS_LISTEN` or `RPM_EVENTS_TARGET`, so the syslog listener
never started — the same cause as the CrowdSec credentials a
milestone earlier: a local compose file copied over the running one.
Both sets live in the file now, so recreating the container cannot
lose them again. Every attack screen had been quietly showing
yesterday.

### What the map does not draw

A graticule and real country positions, and no coastline. A hand-drawn
world outline at this scale would be decoration pretending to be data;
the positions are real, so the marks land where the countries are.
Geography is resolved when the map is drawn, not when an event is
stored: that keeps the lookup off the ingest path, which runs at the
busiest moment there is, to answer a question almost no event is ever
asked.

### A scale, not a palette

The protection column showed one forbid sign in three colours, which
asks the reader to remember which colour means more and cannot tell
the two learning modes apart at all. Bars that fill left to right say
how much of the job is being done, and have room for five states
rather than three.

---

## M36 · The gaps, closed

A re-read of what had been asked against what had been built, checked
against the code rather than recalled. Five things were incomplete.

| | | |
|---|---|---|
| ✅ | `M36-1` | Search moved to the server and covers every kind of object |
| ✅ | `M36-2` | The pool's rails carry the same travelling dot as the connectors |
| ✅ | `M36-3` | The status bar names each system instead of aggregating |
| ✅ | `M36-4` | CrowdSec's installed lists, with an entry count each |
| ✅ | `M36-5` | The fleet chart can be cleared, not only reset |

**Search** was the worst of them: it matched against whatever the open
screen had already loaded, so it found hosts and certificates and
silently missed redirections, streams, exceptions, cache profiles,
blocklists and the rest. A partial search is worse than none, because
an empty result reads as "not there". It is one endpoint now, with a
query per kind — written out rather than generated, because each kind
has its own idea of what somebody would type to find it.

**CrowdSec's lists** needed the entrypoint's `chmod` widened from the
GeoLite2 databases to the data files the collections bring with them:
they arrive `0600` and the unprivileged panel could not read them.
Published threat intelligence, the same bytes every installation
receives, so there is nothing there to protect. Which collections are
installed is still a `cscli` decision inside CrowdSec's own container
— the LAPI exposes no catalogue — and the screen says so rather than
implying a switch it does not have.

**The fleet chart** treated an empty selection as "draw everything",
so there was no way to draw none. A sentinel distinguishes a
deliberate empty choice from an untouched one.

---

## M35 · Other people

| | | |
|---|---|---|
| ✅ | `M35-1` | Who else is signed in, and what they have open |
| ✅ | `M35-2` | A warning when somebody else has the same host open |
| ✅ | `M35-3` | An apply elsewhere says who did it |
| ✅ | `M35-4` | Client certificates are configurable, not just reported as missing |
| ✅ | `M35-5` | The docked map is full width; an editor opens below it |
| ✅ | `M35-6` | The pool fans out when its icon is clicked |
| ✅ | `M35-7` | Selection is the icon, not a box over the neighbouring labels |
| ✅ | `M35-8` | The status bar is pinned to the bottom of the work area |

Presence is advisory and never a lock. A lock that can be held by a
closed laptop is one somebody has to be able to break, and a system
that lets you break locks has not really got locks — so this says what
is happening and leaves the judgement to the people involved.

### A discard that emptied the fleet

Restoring the configuration deleted `proxy_host`, which cascades to
`placement` — and `placement` had been left out of the restored set on
the grounds that it was "the fleet". So every discard silently
unassigned every site from every proxy. Nothing rendered, every
per-host column went blank, and the plan reported nothing to apply
because there was nothing placed to compare. Excluding a table while
deleting its parent is the worst of both worlds. `placement` is
restored now, and a restore that would leave an enabled site assigned
to no proxy fails inside the transaction instead of committing.

Found by the suite, after the same discard removed the fixtures that
nine later checks depended on — which is also the mistake an operator
makes, and is why the button now says what it will go back to.

---

## M34 · Discarding changes, and a trial you can set

| | | |
|---|---|---|
| ✅ | `M34-1` | Discard pending changes: the configuration goes back to what the proxies run |
| ✅ | `M34-2` | A snapshot is taken at every successful apply |
| ✅ | `M34-3` | The trial length, and whether one is offered, are settings |

### What a discard will not touch

The restored set is written out in `configTables`, and is only the
configuration the proxies are rendered from. Excluded deliberately:

| | |
|---|---|
| `node`, `placement` | the fleet. Reverting which proxies exist could orphan a running agent, and it is not what "undo my edit" means |
| `app_user`, `api_token`, `acme_account`, `webauthn_credential` | credentials. An undo that quietly removed a colleague's account would be a security problem wearing a convenience label |
| `audit_log`, `waf_event`, `config_revision` | history. It happened |
| `geoip_database` | a fetched artefact, tens of megabytes, nobody edits it |
| `notification_target`, `smtp_settings`, `backup_schedule` | operational wiring, not rendered config |

All of it or none of it, in one transaction: a discard that half-worked
would leave a configuration nobody wrote.

### The same SQL mistake, twice

`pg_get_serial_sequence` RAISES on a table with no such column rather
than returning null, and SQL gives no guarantee that a `WHERE` clause
filters rows before evaluating the other expressions in it. Asking
"which of these tables have a sequence on `id`" in one statement still
evaluated it for the tables that have none, and one raised error aborts
the whole transaction — so every discard failed with "commit
unexpectedly resulted in rollback". It is the same mistake as the
`CASE` in `SchemaVersion` fixed in M33: assuming PostgreSQL evaluates a
condition before the branch it guards. The catalogue question is now
asked first, on its own.

---

## M33 · A trial apply, scheduled backups, and a restore that works

| | | |
|---|---|---|
| ✅ | `M33-1` | Apply on trial: live now, put back on its own unless kept |
| ✅ | `M33-2` | Scheduled backups with retention (closes `M10-6`) |
| ✅ | `M33-3` | Restoring into an empty database — two bugs, both fatal to disaster recovery |
| ✅ | `M33-4` | The request-path diagram: centred, backends inside it, dockable, live |
| ✅ | `M33-5` | "n not set up" expands into the stages, each a way to configure it |
| ✅ | `M33-6` | Status along the bottom of the work area, not inside the menu |
| ✅ | `M33-7` | Attack bullets coloured by severity; the incident link opens the incident |
| ✅ | `M33-8` | `M4-3` settled: trusted sources verified unusable rather than unverified |

### Two bugs that made disaster recovery impossible

Restoring into a fresh Postgres — the case backups exist for — had never
worked:

- `SchemaVersion` used `CASE WHEN to_regclass(...) IS NULL THEN 0 ELSE
  (SELECT count(*) FROM schema_migrations) END`. PostgreSQL parses and
  plans the whole statement before evaluating anything, so the ELSE
  branch failed at parse time regardless of the condition. The query
  written to tolerate an empty database never could — and its comment
  said it had already been fixed once.
- The schema check then compared the archive against the **target**
  database's schema, which on a fresh restore is 0, so every archive
  looked newer and was refused. It now compares against the migrations
  compiled into the binary.

Proven: a scheduled archive restored into an empty database, 5 hosts and
2 certificates recovered.

### On `M4-3`, settled

`trusted-sources` is accepted by the v1beta1 schema: the name and
`minNumOfSources` reach the compiled policy. The source list does not —
not as `sources-identifiers`, not as `sourcesIdentifiers`, and not with
a companion `source-identifiers` block, which compiles to null. The
element can be created and cannot be given any sources. The
documentation also describes it as input to the learning engine, not a
bypass; the bypass the name suggests is an exception with a source
condition, which already ships.

---

## M32 · Country rules without a second account

| | | |
|---|---|---|
| ✅ | `M32-1` | The country database can come from the copy CrowdSec already keeps |
| ✅ | `M32-2` | Its real age is reported — the data's, not the file's |
| ✅ | `M32-3` | A stored database is now actually switched on |
| ✅ | `M32-4` | It ships only to nodes with a site that uses country rules |
| ✅ | `M32-5` | The lab's CrowdSec credentials live in compose, not in a container by hand |

### What testing it found

Two bugs in code already shipped:

- **A refreshed database was never switched on.** `SaveGeoIPValidated` stored
  the bytes but not `tenant_setting.geoip_database`, which is what the
  renderer gates on. The upload path always did both; the scheduled refresh
  never did — so M28's auto-refresh downloaded, validated and silently
  ignored every database it fetched. That is also why geoip2 was built but
  never loaded.
- **CrowdSec's copy is stale.** The file is refreshed every few days; the
  data inside it, on this installation, was built 314 days earlier. The panel
  reports the build date and says so, because a stale country database does
  not fail — it answers confidently and wrongly.

---

## M31 · Alerts, with somewhere to go

| | | |
|---|---|---|
| ✅ | `M31-1` | Alerts are their own screen, not the tail of settings |
| ✅ | `M31-2` | The mail relay is a setting: server, port, security, username, password |
| ✅ | `M31-3` | Telegram joins email and webhooks |
| ✅ | `M31-4` | Each destination picks which alerts it wants |
| ✅ | `M31-5` | Both can be tested before you need them |

Neither secret is ever returned to a browser, and saving a form without
retyping one keeps it. The mail password is stored as given, which the
migration says plainly: the ACME account key and every uploaded private
key already sit in this database in the clear, so the database is the
trust boundary and encrypting one column with a key held beside it
would buy nothing while implying otherwise.

---

## M30 · Signs, sources, and what a chart is for

| | | |
|---|---|---|
| ✅ | `M30-1` | Events name the proxy that saw them — they never did |
| ✅ | `M30-2` | Blocklists of your own, pushed into CrowdSec under their own origin |
| ✅ | `M30-3` | A status bar: proxies, database, CrowdSec, check-ins |
| ✅ | `M30-4` | Your account at the foot of the menu, with a way out beside it |
| ✅ | `M30-5` | Smooth lines with a readout under the pointer |
| ✅ | `M30-6` | Statistics rows open into a thirty-day trend |
| ✅ | `M30-7` | Banner signs, and a severity scale that includes warnings |
| ✅ | `M30-8` | Protection colour says what happens to a request |
| ✅ | `M30-9` | Nine WAF profiles, not two |
| ✅ | `M30-10` | The fleet chart draws the proxies you pick |
| ✅ | `M30-11` | Tips moved to the account; notices became toasts |

---

## M29 · The backlog, cleared

| | | |
|---|---|---|
| ✅ | `M29-1` | Presets are a managed list under Exceptions, per site, with what each gives up |
| ✅ | `M29-2` | CrowdSec sources reported with counts, and mutable at the edge |
| ✅ | `M29-3` | Certificates can be renamed, and uploaded material replaced |
| ✅ | `M29-4` | The wizard checks the backend and the name before the site exists |
| ✅ | `M29-5` | Access lists, redirections, streams, cache and WAF profiles, exceptions → one list |
| ✅ | `M29-6` | The backend pool always shows, and reports scheme, address, port, share, role, health |
| ✅ | `M29-7` | Actions always visible; the switch last; the deny sign no longer a solid disc |
| ✅ | `M29-8` | One version line on the sign-in screen, not two |

Event logs — attacks, CrowdSec decisions, revisions, unblock requests — stay
tables on purpose. They are readings, not objects, and a card list of four
thousand addresses helps nobody.

---

## M28 · The account, the map, and a security pass

| | | |
|---|---|---|
| ✅ | `M28-1` | Your account: name, email, phone, password, authenticator, passkeys |
| ✅ | `M28-2` | Passkeys registerable only in a secure context; sign-in offered only when one exists |
| ✅ | `M28-3` | The request path is its own overlay, opened from a diagram icon, out of the drawer |
| ✅ | `M28-4` | Each stage links to the setting that controls it |
| ✅ | `M28-5` | On a phone the map turns ninety degrees and reads downward |
| ✅ | `M28-6` | A deny sign rather than an octagon; tooltips in 120ms, not a second |
| ✅ | `M28-7` | One search over every object; the per-screen box is gone |
| ✅ | `M28-8` | An expired session redirects from anywhere, not only where the caller checked |
| ✅ | `M28-9` | GeoIP as a feed: age, staleness, manual refresh and a weekly schedule |

### What the security pass found

| | |
|---|---|
| Secrets in responses | none across eight endpoints |
| Unauthenticated reach | every endpoint 401 |
| CSRF on a cookie session | refused 403, and the write did not happen |
| Cookie flags | `HttpOnly`, `SameSite=Lax`, and `Secure` whenever the request arrives over https |
| Headers | CSP, `frame-ancestors 'none'`, `base-uri 'none'`, nosniff, DENY, no-referrer |
| Logs | nothing sensitive in twenty minutes of traffic |
| Images | 0 critical, 0 high across all five |
| Expired session | 401, and the client now redirects from any call |

---

## M27 · Statistics, and a wave of what was asked for

| | | |
|---|---|---|
| ✅ | `M27-1` | A Statistics screen: by site, and by object — backends, certificates, cache, proxies |
| ✅ | `M27-2` | Per-site certificate age and expiry, backend latency, cache hit ratio, requests and attacks |
| ✅ | `M27-3` | Backends grouped by address, so a shared machine shows how many sites it would take down |
| ✅ | `M27-4` | Status cells are signs with the words on hover: a stop sign blocks, a triangle watches |
| ✅ | `M27-5` | An attack in the timeline opens that attack in the feed |
| ✅ | `M27-6` | Access list moved to the top of the Access tab, where it is looked for |
| ✅ | `M27-7` | Traffic shaping became its own **Rate limits** tab |
| ✅ | `M27-8` | Routes explain themselves against the General backends |
| ✅ | `M27-9` | A real explanation on every screen, and one switch to hide them all |
| ✅ | `M27-10` | Passkey sign-in offered only over a secure context AND with someone enrolled |

---

## M26 · Density, and a diagram that fits

| | | |
|---|---|---|
| ✅ | `M26-1` | Rows are ~46px: a screen holds fifteen sites, not four |
| ✅ | `M26-2` | The host list uses `CardList` — the hand-written copy had lost its grid tracks and collapsed to one column |
| ✅ | `M26-3` | The switch and the actions are one cluster with a rule down its left, not a control alone at the far edge |
| ✅ | `M26-4` | The flow collapses stages that are not configured into one chip |
| ✅ | `M26-5` | A refusal is a branch leaving the line reading "refused → 403", not a bare badge |
| ✅ | `M26-6` | `.tl` collision fixed — the timeline was indenting every toggle label in the app |
| ✅ | `M26-7` | "Placement 2" became "Proxies"; tab counts no longer weld themselves to the name |

---

## M25 · One list treatment, and a diagram that moves

| | | |
|---|---|---|
| ✅ | `M25-1` | Properties are one grid with shared tracks, so a column means the same thing down the whole page |
| ✅ | `M25-2` | Every row carries a stripe, green included — an unmarked row reads as unchecked, not healthy |
| ✅ | `M25-3` | The row says more: TLS and its expiry, attacks in 24h, proxies, balance method, routes |
| ✅ | `M25-4` | `CardList`, one component, so certificates and the rest get the same treatment |
| ✅ | `M25-5` | The request path runs left to right with the request travelling along it |
| ✅ | `M25-6` | "What changed" is always the last section |

The properties used to be a flex row that wrapped, so each row's
columns began at a different x — the page read as a pile rather than a
list. That was the "disorganic" complaint and it was exactly right.

---

## M24 · How a request reaches a site

| | | |
|---|---|---|
| ✅ | `M24-1` | A per-host diagram of the request path, generated from that host's own configuration |
| ✅ | `M24-2` | Drawn in the order the rendered config applies, with what each stage can refuse |
| ✅ | `M24-3` | A stage that is switched off is drawn greyed, not omitted |
| ✅ | `M24-4` | The suite asserts the order, so the diagram cannot drift from the renderer |

The order is the one thing no settings screen can tell you. Reputation
really is checked before the WAF, the WAF before the cache, and a
country rule before either — and the useful fact about an access list
is often that there isn't one.

---

## M23 · The designs you picked

Chosen from the twenty-five proposals: **L10** for the list, **S1**,
**S11** and **S13** for the site page.

| | | |
|---|---|---|
| ✅ | `M23-1` | The host list is blocks, not a table: an initial square, the domain, then labelled properties 26px apart |
| ✅ | `M23-2` | Sorting moved to a control, since the table headings that carried it are gone |
| ✅ | `M23-3` | "What changed" — the host's own history from the audit log, as a timeline |
| ✅ | `M23-4` | Guided setup for a NEW host: four steps, and protection cannot be skipped |
| ✅ | `M23-5` | Editing keeps the tabbed drawer — a wizard to change one setting would be worse |

The history deliberately does not claim which revision carried each
change: the audit log does not record that, and inferring it from "the
next revision after this timestamp" would be a guess printed as fact on
the page people use to explain an outage.

---

## M22 · The host list says what it means

| | | |
|---|---|---|
| ✅ | `M22-1` | "prevent" and "detect" became "Blocking attacks" and "Watching only" |
| ✅ | `M22-2` | DNS "missing" became "No record"; backend `200 · 2ms` became "Answering", with the code beneath |
| ✅ | `M22-3` | A second line lines up with the text above it, not under the icon |
| ✅ | `M22-4` | Turning a site OFF asks first; turning one on does not |

`prevent` and `detect` are open-appsec's vocabulary, not the
operator's. A column reading "detect" does not tell anyone that attacks
are reaching the site. "Watching only" does.

---

## M21 · Navigation icons that are drawn

| | | |
|---|---|---|
| ✅ | `M21-1` | Eighteen unicode glyphs replaced with one drawn SVG set, 19px |
| ✅ | `M21-2` | Coloured by group — four hues, not fifteen and not none |
| ✅ | `M21-3` | The active and hovered row takes the accent, so the icon never competes with the selection |

A glyph takes whatever the font gives it. `⚡` arrived as a colour
emoji on some systems, `⌸` as a missing-character box on others, and
every one of them rendered grey at whatever weight the fallback
happened to have.

---

## M20 · A detail page you can scan

| | | |
|---|---|---|
| ✅ | `M20-1` | Serving, Protection, TLS and Recent attacks are each their own card, harmonised |
| ✅ | `M20-2` | Labels in the text face: 150px monospace down the left is gone |
| ✅ | `M20-3` | Attacks as a timeline — a rail, a dot per event, colour saying stopped or watched |
| ✅ | `M20-4` | Sections rise in as the page assembles, 40ms apart, skipped under reduced-motion |

Every fact about a site arrived in one unbroken column of label/value
pairs. Correct, and nothing for the eye to land on between "listening"
and "countries". The groups were already there as headings; they are
containers now.

---

## M19 · Notices that leave

| | | |
|---|---|---|
| ✅ | `M19-1` | An apply outcome is a badge above the page that hides itself, not a card in the content |
| ✅ | `M19-2` | "Revision N was applied elsewhere" is logged to the console and shown no further |
| ✅ | `M19-3` | A failure holds longer than a success, and pausing on it stops the clock |
| ✅ | `M19-4` | The filter row is one segmented control — the previous change to it never actually applied |

Three cards used to appear in the content: the apply result, the
"applied elsewhere" notice, and a standing "not live" explanation the
header pill already made. Each pushed the work down the page and stayed
until dismissed. An event belongs above the page and should take itself
away.

---

## M18 · Text you can read

| | | |
|---|---|---|
| ✅ | `M18-1` | Monospace kept for data you would paste into a shell; labels, states and headings set in the text face |
| ✅ | `M18-2` | Sizes raised: 8.5–11.5px became 10.5–13.5px |
| ✅ | `M18-3` | Severity icons 13px → 18px; row actions 14px → 17px and coloured at rest |

Fourteen rules set labels, nav items, column headings and status words
in 9px monospace. That is what read as "terminal-style" and rendered
badly — monospace at that size has no room to resolve. It now marks
only what it should: a rendered config, a digest, an address.

Two cascade collisions turned up while doing it: a second `.seg button`
rule overrode the first with a smaller size, and duplicate `.authlogo`
and `.authfoot` rules meant an edit landed on the one that loses.

---

## M17 · The database we already have

| | | |
|---|---|---|
| ✅ | `M17-1` | Offer CrowdSec's GeoLite2 database for country rules instead of asking the operator to upload one |

CrowdSec's container already holds `GeoLite2-City.mmdb` and
`GeoLite2-ASN.mmdb`, fetched by its `geoip-enrich` parser, while the
panel tells the operator to go and find a GeoIP database. Reusing it is
a **licensing** question before a technical one: MaxMind's terms govern
that file and this project ships only what it may redistribute. Needs a
decision, not just code. See ADR-020.

---

## M16 · Editing a host should not change it

Reported from use, two separate faults in the host list.

| | | |
|---|---|---|
| ◐ | `M16-1` | Not reproducible: opening a host writes nothing. The one immediate-effect control in the drawer now confirms |
| ✅ | `M16-2` | Per-row Edit and Delete in the host list, where people look for them |
| ✅ | `M16-3` | Delete confirms by name and says what goes with it |

On `M16-1`: measured, and opening a host writes nothing — the host comes
back byte-identical, no audit row, nothing pending. The suite pins that
invariant now. What the drawer *did* have is Drain/Resume, which takes a
node out of DNS the instant it is pressed while every other control
there waits for Save. That is the one thing in the form that could
change status without saving, so it asks first and says it acts
immediately. If the status change seen was something else, the reproduction
would help: the invariant test will now catch a regression of this shape.

Delete existed in the API from the beginning and in a bulk bar behind the
checkboxes. It was never on the row, so the visible operations were edit
and disable and the reasonable conclusion was that hosts cannot be
removed.

---

## M15 · Status, shown as status

Reported from use: the interface leans on small rounded pills for
everything — protection mode, backend health, DNS state, counts. They all
look alike, so nothing reads as more urgent than anything else, and a red
pill saying "missing" sits at the same visual weight as a grey one saying
"2 balanced".

| | | |
|---|---|---|
| ✅ | `M15-1` | Severity icons instead of pills: a tick when healthy, a warning triangle in yellow, orange or red as it worsens |
| ✅ | `M15-2` | Counts and labels that are not states stop looking like states |
| ✅ | `M15-4` | Row actions appear on hover; a red Delete on every row was louder than the status beside it |
| ✅ | `M15-5` | Filters became one segmented control instead of seven chips above a table of chips |
| ✅ | `M15-6` | A left-edge stripe marks only the rows that are unprotected or down |
| ✅ | `M15-3` | One severity vocabulary across every screen, so the same shape means the same thing |

A page where everything is a coloured badge is a page where nothing
stands out. Scanning a host list should surface what is wrong before any
of it is read.

---

## M14 · Apply, as a reviewed action

Reported from use: **Apply changes** was pressed with nothing pending and
it applied anyway, producing revision 47 and a "live" banner for a change
that did not exist. An apply that does nothing should not be offered, and
an apply that does something should say what before it runs.

| | | |
|---|---|---|
| ✅ | `M14-1` | The button is disabled unless something is actually pending |
| ✅ | `M14-2` | Pressing it shows WHAT will be applied, and asks to confirm |
| ✅ | `M14-3` | The outcome is stored and the per-node log kept, not only shown once |
| ✅ | `M14-4` | Afterwards, a notification at the top — not a wall of transcript |

"Is there anything to apply?" is now a question for the server: it
renders the fleet and compares the digest with the live revision. The
old flag was set by any refresh, which is why the button stayed lit.

Two defects fell out of building it. The revision log joined over
deployments, so a two-node fleet listed every revision twice and LIMIT
counted joined rows — asking for 50 returned 25. And a PUT that omitted
`waf_profile_id` silently detached it, leaving the site answering
attacks with 200 while the panel stayed green; that is refused now
unless `allow_unprotected` says it is meant.

---

## M13 · Regression cover

| | | |
|---|---|---|
| ✅ | `M13-1` | 66 checks, up from 34, through a real proxy and a real public HTTPS endpoint |
| ✅ | `M13-2` | Affinity, failover, TLS chain, HSTS, error pages, snippet escape, backup round trip |
| ✅ | `M13-3` | A test comparing enum literals in Go against the CHECK constraints |
| ✅ | `M13-4` | Purge, shaping limits and mTLS are in the suite, on their own throwaway fixtures |

Each check added here exists because something shipped broken: caching
that never rendered, HSTS deleted by an unrelated header, a snippet that
escaped its block. The suite is verified by reintroducing a bug and
confirming it fails.

---

## M12 · Backend pools

| | | |
|---|---|---|
| ✅ | `M12-1` | Weighted round robin, fewest connections, and by client address |
| ✅ | `M12-2` | Backup backends: traffic only when every primary is unavailable |
| ✅ | `M12-3` | Session affinity by cookie — a session keeps its backend across a changing pool |
| ✅ | `M12-4` | Retry on the next backend, bounded by pool size, with a short connect timeout |
| ✅ | `M12-5` | Health for every backend, not just the first |
| ✅ | `M12-6` | Inherited response headers re-emitted where a location sets one — see ADR-017 |

Affinity is keyed on a cookie rather than the client address. `ip_hash`
is still offered and is not the same thing: everyone behind one NAT lands
on a single backend, and a phone changing network changes backend
mid-session. A cookie follows the session.

Consistent hashing means a pool change moves roughly 1/N of sessions
rather than all of them, and a session whose backend dies is served by
another and returns when it recovers — both measured.

---

## M11 · Known gaps in the schema

Carried here rather than left as columns nobody can explain.

| | | |
|---|---|---|
| ✅ | `M11-1` | Per-path routing: a path routes to its own weighted pool, with the same failover the site has |

Everything else that was orphaned has been either implemented or removed:
`certificate.key_type` and revision lineage now work, and the dead
DNS-01 columns, `app_user.nickname` and the `role_permission` table are
gone — ADR-013 keeps roles in code, and two sources of truth for
permissions is one too many.

---

## M9 · Traffic shaping

Per host: what it may consume, and how fast a client may ask.

| | | |
|---|---|---|
| ✅ | `M9-1` | Bandwidth ceiling per host: connections at once x rate per connection |
| ✅ | `M9-2` | Per-visitor connection limit, so one client cannot take the whole allowance |
| ✅ | `M9-3` | Request rate with a burst, delayed or refused |
| ✅ | `M9-4` | Full speed for the first N KB, so a shaped site does not feel broken |
| ✅ | `M9-5` | Refusals answer 429 with the styled page, not nginx's 503 |

`limit_rate` is **per connection**, so a rate on its own is not a cap: a
hundred visitors at 512 KB/s is 50 MB/s. Pairing it with a connection limit
keyed on the server name is what makes a real ceiling, and the interface
shows that figure rather than leaving it to be worked out.

Two limits worth knowing. Each proxy enforces independently, so a fleet of N
proxies serving one host can reach N times the ceiling — stock nginx has no
shared counter across machines. And this shapes what goes **out** to
visitors; inbound traffic has already crossed the network by the time nginx
sees it, so shaping that needs `tc` on the interface.

---

## Not planned

Said out loud so nobody waits for them.

| Item | Why not |
|---|---|
| Active health checks | An nginx Plus feature. Passive checking is what stock nginx offers, and pretending otherwise would be a lie in the interface |
| Running a rebuilt nginx | Stock nginx is the point: security releases arrive the way everyone else gets them |
| Shipping third-party application images | Everything is built from packages so it can be rebuilt, re-tagged and redistributed from your own registry |
| A plugin system | Not until the core is finished. A plugin API freezes internals that are still moving |
