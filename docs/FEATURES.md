# What it does, in detail

The README lists these in a sentence each. This file is the long
version: what each part actually does, and why it is built that way.

## The parts

### Stock nginx, genuinely

nginx from the distribution's own packages — not a fork, not a
patched build. Modules come from the distribution too: `stream`, njs,
cache-purge, headers-more, geoip2, brotli. When a security release lands, you
get it the way everyone else gets it.

The one thing compiled here is the open-appsec attachment, because upstream
ships it only as source. It is compiled against *this* nginx, and nginx refuses
to load it if the ABI disagrees — so a mismatch is caught at startup, not at
three in the morning.

### A WAF that survives an upgrade

Protection is set by **named profiles**, shared across hosts. At a few hundred
hosts, *"which of these block high-confidence attacks?"* has to be answerable
at a glance, and changing a policy has to be one edit instead of hundreds.

Inspection happens **before** the cache is consulted, so a cached hit is still
inspected. That is the failure mode nobody tests for, and it is covered by a
gate here.

### Real load balancing

Several backends per host, each with a weight. Round robin, least connections,
IP hash, or a key you choose. A backend can be marked **backup** — used only
when the others are down — or taken **out of rotation** without deleting the
row and losing its settings.

```nginx
upstream rpm_up_4 {
    server 10.0.0.11:8080 weight=3 max_fails=2 fail_timeout=15s;
    server 10.0.0.12:8080 weight=1 max_fails=2 fail_timeout=15s;
    # taken out of rotation from the panel; the row is kept so its settings are not lost
    server 10.0.0.13:8080 down;
    server 10.0.0.14:8080 weight=1 backup max_fails=2 fail_timeout=15s;
}
```

Health checking is **passive** — failures take a backend out, and it is tried
again later. Active probing is an nginx Plus feature, and this does not pretend
to have it.

**Session affinity** keeps a visitor on one backend across a changing pool, by
a cookie the proxy sets or one the application already uses, hashed
consistently so adding a backend moves roughly one session in N rather than
all of them.

**A path can have its own pool.** `/api` goes to one set of backends and `/` to
another, each with its own weights, backup servers and failover — so a routed
path does not quietly go down by itself while the rest of the site stays up
around it.

### The request path, drawn

Shown above. Every stage carries a pencil that opens the setting behind it,
including on the proxies and the backends, so the diagram is somewhere to
work rather than only somewhere to look. A grey stage is one that is not
configured on this site, which is usually the answer to *"why did that get
through?"*, and a **+** on the line between two stages offers what could go
there.

Nodes can be dragged, and the arrangement is kept with the site — a diagram
someone laid out to explain a host stays laid out for whoever opens it next.

### Nothing is lost quietly

Leaving a form with unsaved edits asks first, and offers to save. One button
per page, not one per section. Applying a change is reviewed, and can be put
on trial: if nobody confirms it, the previous configuration comes back on its
own — so a change that locks you out undoes itself.

### Sign-in that holds up

Argon2id, TOTP, **passkeys**, and **OIDC single sign-on** — Authorization
Code with PKCE, a nonce checked inside the ID token, and group-to-role
mapping from your directory. Wrong password and unknown account return
byte-identical responses, so the panel cannot be used to find out who has an
account. A password reset from the host ends every session, and the API — not
just the interface — refuses to let that account do anything until a new
password is set.

Locked out anyway? `rpm-core user passwd you@example.net` from the host. A
panel with no recovery path is an outage waiting to happen.

### Built from packages, redistributable

Every image starts from an OS base and installs packages — nginx, PostgreSQL,
CrowdSec, the lot. None of them is somebody else's prepared application image,
which means you can rebuild, re-tag and redistribute them yourself, and when a
CVE lands you are one rebuild away rather than waiting on a vendor.

Current scan: **0 critical, 0 high** across all five images.

There is exactly one exception, and it is opt-in: CrowdSec's firewall bouncer,
which drops bans into nftables on the host. Upstream ships a binary and an
image and no package exists. It sits behind its own compose profile, nothing
depends on it, and the njs remediation that ships inside `rpm-proxy` already
refuses banned requests at the proxy without it.

That standard drove a real decision. CrowdSec was first built from the
vendor's signed Debian packages, which worked and scanned at 56 HIGH — every
one unfixed, 50 of them already present in `debian:trixie-slim`, with no
version to upgrade to. The same release is packaged for Alpine, which scans
clean and is half the size. The cost is an `alpine:edge` base, so a rebuild
is not reproducible across time; the Debian build is kept beside it for
anyone who would rather have a stable channel.

### Knowing who is attacking you

Every attack carries the country it came from — flag and name, in the
lists and not only on the map. It is resolved when the row is served,
so it answers for events recorded before a database was ever loaded.

Clicking any source address opens a panel with both halves of the
question. What this installation has seen from it: how many events, how
many blocked, first and last, how many sites, and what they mostly
tried. And what the registry says: owner, netblock, AS, and the address
to report abuse to, with the whole record underneath.

It speaks WHOIS on port 43 rather than calling a lookup service, which
would otherwise see every address you investigate — an incident history
worth more than the answers it returns. Answers are cached for a week,
because the registries rate-limit hard and registration data moves on
the order of years. [What this sends](SECURITY.md#what-leaves-the-installation)
· [The country database](GEOIP.md)

### The screens keep up on their own

The attack map and the attack list refresh every five seconds while you
are watching them, with a button to stop if you would rather they held
still. Watching an attack unfold should not mean pressing reload.

### Uptime measured from where a visitor stands

A probe from the control plane answers "could I reach this backend just
then", and the control plane is not on the network a proxied backend
usually lives on — so for many backends that probe answers permanently
"down" while the site serves perfectly, and that figure reaches the
public status page.

The proxy now counts what each request's backend actually did, and
where both signals exist the real one wins. Each figure says which it
is. A probe that cannot see a backend records "unknown" rather than
"down": it opens no outage and reaches no status page.

---

## How it is wired

Five containers: the control plane and its database, and on each proxy host an
nginx with the open-appsec attachment plus a small agent beside it.

**Everything above the agents is intent. Everything at and below them is
fact.** The database says what should be true; the agent reports what is; a
rollout is not finished until they agree.

`rpm-core` holds **no SSH key, no Docker socket, and no write path to any
node**. It can only ask an agent — and the agent validates the configuration
and proves enforcement before accepting it. Compromise the control plane and
you still cannot quietly rewrite a proxy.

**A proxy keeps serving when everything above it is gone.** Stop the control
plane and the fleet carries on with what it already has: nginx is serving from
files on its own disk, and nothing in the request path calls home.

> Diagrams of the rollout, the container layout and the request path are in
> **[docs/IN-ACTION.md](IN-ACTION.md)**.

---

## What is proven, and how

Proven in the lab, each with evidence rather than assertion. A regression
script exercises **205 of these** through a real proxy and a real public
HTTPS endpoint — `scripts/regress.sh`, run on the proxy host. It is the
same script used before every change here is called done.

**The engine.** Render, validate, stage, activate, prove blocking, roll back.
One site across several proxies, each node getting only what is placed on it.
Drain a proxy for maintenance without taking the site down. Drift detection:
the agent reports what is actually on disk, and a hand-edit on one node is
caught and named.

**Protection.** Per-host WAF modes that genuinely differ. The mode *as read
from the node* beside the one you set, so a silent downgrade is visible.
Exceptions and eight presets for software that trips rules. Country rules and
a global allowlist that overrides them. Access lists. CrowdSec, with our own
njs remediation and a console for bans — enforced in the proxy rather than
the firewall, and switchable per site, for the one host behind a CDN whose
egress addresses collect other people's bans.

**Certificates.** ACME issuance and renewal, proven against Let's Encrypt
staging and in production, with a dry run and the full transcript of every
attempt. Renewal reads the CA's own hint (RFC 9773) and takes whichever is
earlier, its window or two thirds of lifetime — a hint may pull a renewal
forward, never delay one. **Client certificates** too: a CA per host, verify
required or optional, and the verified subject passed upstream. HTTP-01,
and DNS-01 for wildcards through Cloudflare, RFC 2136 or a webhook of your
own — including the propagation check that is the difference between DNS-01
working and failing in a way the CA's error does not explain.

**Operations.** Backend and DNS health, uptime history with outage windows
and an opt-in public status page, per-proxy CPU, memory and disk, an attack
feed searchable by the reference a blocked visitor receives, and the attack
rate per thousand requests — which is what tells a successful tuning change
apart from a quiet week. Webhook alerts, roles, audit, usage export as CSV,
and config export with the diff shown before anything is applied.
Cache hit ratio and response-time percentiles are charted from counters njs
keeps, and resource use is kept over time rather than only shown live.

**Applying.** The button is disabled when nothing is outstanding, and the
endpoint refuses an empty apply: a reload costs a short window where the WAF
requests can pass uninspected, so applying nothing is not free. Pressing it lists what
will change, by site and node, before it runs; the per-node transcript is kept
on the revision.

**The inspection window is yours to set.** The open-appsec attachment allows a
fixed time for a verdict and then serves the request, so the number is a direct
trade between how long a visitor waits and how much traffic is examined when the
proxy is busy. It ships at 50&nbsp;ms, which measured poorly — on a two-core
proxy, back-to-back attacks had 9 of 30 served before inspection finished.
**RPM Improved sets 500&nbsp;ms**, where the same attacks were all inspected,
and exposes it in **Settings → Inspection window** so you can tune it to your
own hardware and traffic. The measurements and how the value reaches the
attachment are in [docs/PROTECTION.md](PROTECTION.md).

**Moving in.** An NginxProxyManager database dump can be read directly —
`sqlite3 database.sqlite .dump` — planned first, then applied. Hosts,
redirections, streams, access lists and NPM's own per-path locations come
across. Certificates cannot: their private keys live on the old host's
filesystem, so a site that had force SSL arrives with it off and the import
says which. Encrypted backup and restore of the whole database, proven by
destroying the lab and rebuilding from the archive.

**Multi-tenant.** Several customers on one installation, each seeing only its
own sites, certificates, protection, alerts and people. Enforced from the
signed-in user and swept endpoint by endpoint with two real tenants rather
than assumed. A platform owner can act in another tenant, which is a mode
entered and left deliberately and shown in a banner throughout.

**Three roles, and a separate platform-owner flag.** Owner runs the tenant
and its people, operator changes and applies configuration, viewer reads. The
flag is what separates running the installation from running one customer, and
an installation always has at least one holder.

**Per-tenant entitlements.** A platform owner decides what each tenant is
*allowed* to switch on — WAF, shaper, IP reputation, country filtering, cache,
access lists, client certificates — and which engines it may place sites on.
A capability is not a permission: an owner with every permission still cannot
use something their tenant was never granted. Withdrawing one a live site uses
is refused and names the sites, because taking protection off a running site
as a side effect of a billing change is not something either screen would
show you.

**Traffic shaping.** A genuine bandwidth ceiling per host, connection and
request limits, measured in the lab at within one percent of what was asked
for.

**When something is refused**, the visitor gets a page with the reference
they can quote and, if you enable it, a form to ask a person to look —
which records a request and unblocks nobody by itself.

Not built: cache purge, mTLS to the client, email delivery, importing from
another proxy manager. Each is listed in [docs/ROADMAP.md](ROADMAP.md)
with what exists instead.

**Back it up.** The database holds every certificate's private key, every
account and every credential; `rpm-core backup create` writes an encrypted
archive of the lot, and [docs/BACKUP.md](BACKUP.md) covers restoring it.

**What inspects a request**, how a site is switched between inspectors,
and what each one can and cannot see -- including why `auth_request`
cannot carry a request body and what is done about it:
[docs/PROTECTION.md](PROTECTION.md).

**Every endpoint and every setting**, generated from the source so they
cannot drift: [docs/ENDPOINTS.md](ENDPOINTS.md) and
[docs/ENVIRONMENT.md](ENVIRONMENT.md). What the product does with
personal data, and what it refuses to do with it, is in
[docs/SECURITY.md](SECURITY.md).

**Watch it from Zabbix.** An optional kit puts RPM Improved's own work under
monitoring — configuration that has not been applied, a proxy that is up but no
longer serving what it was given, certificates that are not renewing, backups that are not
happening, and how hard each site is being attacked. It reads a database role
granted sixty-odd columns and nothing else: no API token, no published port.
[docs/zabbix.md](zabbix.md).

Everything tracked in **[docs/ROADMAP.md](ROADMAP.md)**. Decisions and
their reasoning in **[docs/adr/](adr/)** — including the ones that turned
out to be wrong, and why.

---

<p align="center">
  <sub>MIT · nginx BSD-2-Clause · open-appsec Apache-2.0 · see <a href="NOTICE">NOTICE</a></sub>
</p>
