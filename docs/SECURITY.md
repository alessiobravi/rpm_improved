# Security and personal data

What this product does with data that identifies people, what it
refuses to do, and what it does not yet do. Written after a source
audit on 2026-11-27 and revised on 2026-12-19, when a second audit
found that one of the assurances below did not hold; the findings and
what came of each are at the end, including the ones still open.

Who may change what, and what a tenant is allowed to use at all, is in
[TENANCY.md](TENANCY.md).

---

## Personal data it holds

An IP address identifies a person under most data-protection law, and
a reverse proxy sees nothing but addresses. These are the places one
is written down.

| Where | What | Kept for |
|---|---|---|
| `waf_event` | source address, request path, rule that matched | `RPM_KEEP_ATTACKS_DAYS`, 90 days |
| `login_attempt` | address, the email that was tried, outcome | `RPM_KEEP_LOGINS_DAYS`, 90 days |
| `unblock_request` | address, contact details the person volunteered, their message | `RPM_KEEP_UNBLOCK_DAYS`, 90 days after it is closed |
| `audit_log` | which operator changed what | `RPM_KEEP_AUDIT_DAYS`, 365 days |
| `user_session` | address and user agent of a signed-in operator | until the session ends |
| `app_user` | operator name, email, phone | until the account is removed |
| CrowdSec decisions | banned addresses | the ban's own duration |

A sweep runs daily and once at startup. `0` keeps a table forever,
which is a decision an operator can make rather than one the product
makes for them.

The daily rollups — `request_daily`, `waf_daily`, `host_uptime_daily` —
are **not** pruned. They hold counts per site and no addresses, which
is what lets a year-long graph survive the detail behind it.

## What leaves the installation

Nothing routine. Every outbound call is one an operator configured.

- **Alerts** carry a title, a count and a site name. They do **not**
  carry visitor addresses: an alert goes to a webhook, a Telegram chat
  or an inbox, which keep it for as long as they like, and the address
  is one click away behind a sign-in.
- **CrowdSec** receives addresses the operator bans, because that is
  what a ban is.
- **The country database** is fetched from whichever feed is selected.
  DB-IP, the default, is a plain download and carries no account and no
  identifier. MaxMind receives the licence key. CrowdSec's copy is
  already on the host and nothing is fetched at all. None of them is
  told anything about traffic.
- **WHOIS** is the one place a visitor's address leaves, and only when
  somebody clicks it. Looking up an attacker sends that address to
  IANA and then to the registry holding the range — which is what
  asking a registry means. Nothing else goes with it: not the site it
  hit, not what it did, not who asked.

  This is why it speaks the protocol on port 43 rather than calling a
  lookup service. Such a service would see every address an operator
  investigates, in order, with timestamps, which is an incident history
  and worth more than the answers it returns. Answers are cached for a
  week, so repeat views of the same address ask nobody. An address in a
  private range is never sent, because no registry has a record of one
  and the query would only disclose how this installation numbers its
  own network.
- **Blocklist sources** are fetched with a plain `User-Agent` of
  `rpm-improved`. No query, no identifier.
- **Backend probes** request the site's own health URL.
- **The interface fetches nothing from a third party.** Fonts ship with
  the image, and the content security policy allows no outside origin.

## The public surface

Four things answer without a sign-in, each off unless switched on, and
each exists for somebody who cannot sign in:

- the **ACME challenge** path, which has to work before a certificate
  exists;
- the **status page**, per-site opt-in, which exists to be readable
  when the panel is not;
- the **unblock form**, capped at `RPM_UNBLOCK_PER_HOUR` per address
  and deduplicated, so it cannot be used to enumerate or flood;
- the **sign-in endpoints**, which lock out after
  `RPM_LOGIN_MAX_ATTEMPTS` and answer a wrong password and an unknown
  address identically, in the same time.

A refused visitor is shown a reference. It is a random identifier and
encodes nothing — not the rule, not the pattern that matched. Telling
an attacker which rule fired is free tuning advice.

## What was verified, not assumed

- Every mutating route refuses a `viewer`, **tested by a walk of the
  route table that fails the build if any write route reaches a handler
  without saying what permission it needs**, and spot-checked by signing
  in as one.

  This line previously claimed the same thing on weaker evidence, and it
  was wrong. 43 handlers authenticated without authorizing: a read-only
  account could set `waf_mode` to `inactive` on a live site and apply it
  to the fleet, and did, in a test on 2026-12-19 that was meant to
  confirm the opposite. `requireAuth` establishes *who* is calling and
  never *whether they may*; each handler has to ask. The audit that
  produced the original number counted routes that had a permission
  constant somewhere in the file rather than routes that checked one,
  which is why it read as complete.

  Checking by hand is what failed. The walk is in
  `core/internal/api/authorization_test.go` and it fails loudly, which is
  the only version of this claim worth printing.
- API tokens carry scopes; the middleware requires `write` for any
  mutation and `apply` for an apply.
- Cookie sessions require a custom header on mutations, alongside
  `SameSite=Lax`.
- Passwords are argon2id. API tokens and session tokens are stored as
  hashes.
- Every SQL statement is parameterised. The one query that builds a
  table name does so from a compile-time list.
- No `dangerouslySetInnerHTML` anywhere in the interface.
- No secret reaches a log line, and none is baked into the bundle.

## Current behaviour and planned hardening

Each entry below describes how the system behaves today, what to pair
it with in the meantime, and where it is going next. Documenting them
here lets you design your deployment around the real shape of the
product rather than discovering it later.

**Inspection yields to availability once the window elapses.** The
attachment allows a set time for a verdict and then serves the request,
so a burst of traffic is answered rather than stalled.

**The window is a setting: Settings → Inspection window**, 500&nbsp;ms
by default. The attachment itself ships with 50&nbsp;ms, and 50 measured
poorly — on a two-core proxy, back-to-back attacks had 9 of 30 served
before inspection finished, while the same attacks paced one per
300&nbsp;ms were all inspected. 500 inspects reliably with headroom for
a busy proxy, and raising it further buys more coverage at the cost of
latency under load.

Getting there took a correction worth recording: the value cannot be set
from the open-appsec policy, which accepts the key and ignores it. It
lives in the HTTP transaction handler's own configuration, where setting
it does work. The value now travels in the bundle like everything else,
and a watcher in the agent's container applies it — so the trade can be
made while traffic is flowing. The detail is in
[PROTECTION.md](PROTECTION.md) and
`core/internal/render/templates/local_policy.yaml.tmpl`.

Pair a lowered window with the IP-reputation layer, which acts on
behaviour over time rather than on a single request.

**Secrets at rest are encrypted, keyed by you.**
Certificate private keys, the ACME account key, two-factor seeds, the
GeoIP licence key, webhook signing secrets and the SMTP password are
sealed with AES-256-GCM before they are written, each value carrying
its own nonce behind the marker `rpmenc.v1.`. Password hashes are
deliberately *not* sealed: they are already one-way, and encrypting a
hash protects nothing while making a login impossible to verify
without the key.

The key comes from `DATA_ENCRYPTION_KEY`, and the shipped
`deploy/compose.yaml` will not start without one — so a deployment made
the documented way is encrypted from first boot. Running the binary
directly with that variable empty leaves sealing switched off, which
keeps a bare `go run` usable for development. Adding a startup line
that states which mode is active is a small, welcome improvement, and
until then `deploy/compose.yaml` is the path to follow for anything
holding real data.

Existing rows are migrated by `SealExisting`, so turning the key on
later seals what is already stored rather than leaving a mixed table.

Where it helps and where to add depth: sealing raises the cost of a
stolen database dump considerably. It is not a defence against
something that can already read both the key and the database, so
full-disk or filesystem encryption underneath PostgreSQL complements
it well and the two are designed to stack.

**Keep the key somewhere separate from the database.** It opens what
it sealed, so a backup holding both gives you one thing to protect
rather than two. Key rotation is on the roadmap; today a change means
re-sealing with the new key.

**An account can now be deleted.** `DELETE /api/v1/users/{id}`
removes the row, so an erasure request can be satisfied through the
product. One guard remains, the same one disabling has: the call is
refused if it would leave the installation with no enabled owner,
because nobody could administer it afterwards. Make someone else an
owner first.

**Stored credentials the seal does not cover.** CrowdSec
enrolment credentials and DNS provider credentials are stored so the
service can use them unattended. They are never returned to a
browser. Whether they are sealed depends on the column: the list in
`core/internal/store/sealbackfill.go` is the authority, and anything
absent from it is readable by whatever can read the database.
