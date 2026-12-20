# Tenants, people and what each may use

How one installation serves several customers without any of them
seeing another, who may change what, and how a platform owner decides
what a tenant is allowed to switch on.

---

## The shape of it

Three things are kept apart, because they answer different questions and
conflating them is how the wrong person changes the wrong site:

| | Question | Set by |
|---|---|---|
| **Tenant** | Whose configuration is this? | The platform owner, when creating it |
| **Role** | May this *person* change it? | A tenant owner, per account |
| **Capability** | Is this *tenant* allowed to have it? | The platform owner, per tenant |

All three are checked, in that order. An owner with every permission
still cannot switch on a shaper their tenant was never granted, and a
read-only account in a tenant that has every capability still cannot
change anything.

---

## Tenants

A tenant is a separate configuration: its sites, certificates,
protection profiles, access lists, alerts, exceptions and people are its
own. Nobody in one tenant can see another, and asking for another by
name is refused rather than answered emptily.

**The first account ever created becomes the platform owner.** There is
no second way to get the flag on a fresh installation, and an
installation always has at least one: standing down the last platform
owner is refused.

A platform owner may **act in** another tenant, which is a mode entered
and left deliberately, shown in a banner the whole time. Everything
created or changed while acting there belongs to that tenant. The panel
sends the tenant's handle in `X-RPM-Organisation`; the server refuses
that header from anybody who is not a platform owner.

### What is shared, and only a platform owner changes it

One installation, one copy of the machinery underneath:

- the GeoIP database every lookup reads
- the blocklists every proxy fetches
- the CrowdSec console enrolment and its subscribed lists
- backups — one archive holds every tenant's configuration
- updates to the control plane itself

These are refused to a tenant owner with a clear reason, and refused to
an API token outright, however wide its scope. Nodes, frontends,
certificates and the mail relay are **not** on this list: they are a
tenant's own.

---

## Roles

Three tiers, which is as granular as this product goes:

| Role | May |
|---|---|
| **owner** | Everything within the tenant, including adding and removing its people |
| **operator** | Change configuration, apply it, manage protection, bans and settings — but not accounts |
| **viewer** | Read everything; change nothing |

`admin` was retired in favour of `owner`. Existing accounts migrate on
upgrade, and nothing in the product offers or assigns the old name — a
test walks the tree to keep it that way, because the role picker went on
offering `admin` for a release after it stopped meaning anything.

**A role is not the platform-owner flag.** The flag is separate, is held
by people rather than roles, and is what distinguishes "runs this
installation" from "runs this customer".

---

## Capabilities

What a tenant is *allowed* to switch on, independent of who is asking:

| Key | What it allows |
|---|---|
| `waf` | Inspect requests and block attacks; anti-bot and schema validation |
| `shaper` | Cap requests a second and connections per visitor |
| `reputation` | Refuse addresses CrowdSec or a blocklist calls hostile; manage own bans |
| `geoip` | Allow or block visitors by country |
| `cache` | Serve repeated responses from the proxy |
| `access` | Restrict a site to named addresses, or put a password in front |
| `mtls` | Demand a certificate from the visitor |

Granted per tenant at **Tenancy → Tenants → Capabilities and engines**.

### Two rules worth knowing before you grant

**A new tenant starts with everything, and is narrowed.** The other way
round reads as a fault rather than as a new tenant: its owner signs in,
finds every protection control refused, and cannot tell an empty grant
from a broken installation. Existing tenants keep everything they had
when the feature arrived, for the same reason — an upgrade that quietly
withdrew a capability would stop a site being inspected with a release
note as the only warning.

**Withdrawing something a live site uses is refused, and says which
sites.** The alternative — withdraw it and let the next apply strip it
from the configuration — would take a WAF off a running site as a side
effect of a billing change, which nobody watching either screen would
connect to the other. The drawer shows what each withdrawal would touch
before you attempt it, so the refusal is rarely the way you find out.

To withdraw a capability in use: turn it off on those sites first, then
withdraw it.

### Only what a change switches on counts

A tenant without the cache grant can still edit its sites. The check
reads what a request actually turns **on**, not which fields it
mentions — the panel sends a whole host on every save, so gating on
field presence would refuse every edit and explain it by talking about
caching to somebody changing a backend.

---

## Engines

Proxy engines are platform resources, granted to tenants. One engine can
serve several tenants, which is the point of a shared fleet and was
impossible while ownership and permission were the same column.
`node.tenant_id` remains as the tenant that registered an engine; the
grant is what decides who may place sites on it.

A tenant that is not on an engine cannot place a site there, and is told
so. Taking an engine away while a tenant's site still runs on it is
refused, and names the sites — the same rule as capabilities, for the
same reason.

On upgrade every tenant keeps the engines it already runs on, and a new
tenant is granted every engine the installation has.

---

## Notifications

Alert destinations, the mail relay, SIEM forwarding and alert thresholds
are per tenant. One tenant's email settings do not govern another's, and
a tenant's alerts reach only its own destinations. The relay used for
password resets and invitations is the tenant's own.

---

## What this replaced, and what it fixed

Multi-tenancy existed in the schema long before it worked. Finding out
how it behaved took eight defects, six of which predated this work:

- A **read-only account could disable a WAF** on a live site and push it
  to the fleet. Proven by doing it: `PATCH /hosts/1
  {"waf_mode":"inactive"}` returned 200 as a `viewer`, and protection was
  genuinely off until the row was removed. 43 handlers were authenticating
  without authorizing — `requireAuth` establishes *who*, never *whether
  they may*.
- **No fresh installation ever had a platform owner.** The migration that
  granted it ran before anybody had registered, so it matched nothing.
- The role picker **offered the retired `admin`**, and the CLI assigned it.
- `Store.Users()` **never selected roles**, so every account came back
  with none.
- Certificate issuance **read the default tenant's ACME setting** for
  everybody, so one customer's switch governed all.

Each is covered by a test that was first proven to fail against the old
behaviour. The authorization test walks the route table and fails if any
write route reaches a handler without saying what it needs.

---

## Reading the grants from the API

```
GET  /api/v1/capabilities              what this installation can do
GET  /api/v1/entitlements              what my tenant may use
GET  /api/v1/tenants/{id}/capabilities granted, plus what each is in use by
PUT  /api/v1/tenants/{id}/capabilities {"capabilities": ["waf","cache"]}
GET  /api/v1/tenants/{id}/engines      granted engine ids
PUT  /api/v1/tenants/{id}/engines      {"engines": [1,2]}
```

Everything under `/api/v1/tenants` is platform-owner business: a write
there is refused to a tenant owner, and to a token whatever its scope.
`/capabilities` and `/entitlements` are readable by anyone signed in,
because a tenant's own screens need the names to say what it is they do
not have.

See also [SECURITY.md](SECURITY.md) for what personal data an account
holds, and [API.md](API.md) for authentication.

## Belonging to more than one tenant

A person is not *in* a tenant the way a row is in a table. They hold a
**membership** in each tenant they work in, and the membership carries
the role:

| | Tenant A | Tenant B |
|---|---|---|
| sam@example.net | owner | viewer |

Sam administers A and can only read B. One account, one password, one
set of passkeys, one audit trail — which is the point. Before this,
somebody supporting three customers needed three accounts, and nothing
connected them: three sets of credentials to keep, and no way to answer
"what has Sam done this week".

`app_user.tenant_id` still exists. It is now only **where they land when
they sign in** — their home — not where they are allowed to be.

### What may be done, and by whom

Setting a role **inside** a tenant is the tenant's own business: an owner
there can promote and demote. Giving somebody a tenant they are not
already in, or taking one away, is **platform business**. If a tenant
owner could do it, they could grant themselves a customer.

A person must always be left in at least one tenant. An account in none
can sign in and see nothing, with no screen explaining why, so the
product refuses to create that state rather than produce a mystery.

### What the role applies to

The role is resolved **per request**, against the tenant being acted in.
Reading the account's roles instead would carry the first tenant's
authority into every other one — the whole idea, inverted. A platform
owner is the exception: they are not a member anywhere, and keep the
account's own roles.

### Where to find it

**Users** → the **Tenants** column, which shows how many each person
belongs to and opens the list. The role sits beside each tenant, because
it differs per tenant and a single role picker would be a lie.
