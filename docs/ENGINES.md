# Engines

How the parts fit together, and what each one promises the others. Written so
you can replace the interface — or any single part — without reading the code.

The rule throughout: **a part is defined by its contract, not its
implementation.** Anything that honours the contract can take its place.

---

## The shape of it

```mermaid
flowchart TB
    UI["built-in interface<br/><i>RPM_UI_ENABLED=false turns it off</i>"]
    YOU["your own front end"]

    subgraph control["Control plane"]
        C["rpm-core<br/>render · validate · roll out"]
        D[("rpm-db<br/>PostgreSQL")]
    end

    subgraph edge["Edge · one or more"]
        A1["rpm-agent"] -.-> P1["rpm-proxy<br/>nginx + open-appsec"]
        A2["rpm-agent"] -.-> P2["rpm-proxy"]
    end

    UI -->|cookie + X-RPM-CSRF| C
    YOU -->|Authorization: Bearer| C
    C <--> D
    C -->|mTLS| A1
    C -->|mTLS| A2
    V([visitors]) --> P1
    V --> P2
    P1 --> U([your backends])
    P2 --> U

    style C fill:#FDEBE0,stroke:#C2410C,color:#16181A
    style YOU fill:#E8EDFB,stroke:#1D4ED8,color:#16181A
    style P1 fill:#E6F4EA,stroke:#15803D,color:#16181A
    style P2 fill:#E6F4EA,stroke:#15803D,color:#16181A
```


Everything above the agents is **intent**. Everything at and below them is
**fact**. The whole design turns on keeping those apart: the database says what
should be true, the agent reports what is, and a rollout is not finished until
the two agree.

---

## rpm-core — control plane

**Owns:** the database, rendering, rollout, authentication, the API.
**Does not own:** anything on a proxy. It never writes a configuration file or
signals nginx; only an agent does that.

### Pipeline

```
database → render → bundle → stage → validate → activate → verify → record
                                                     │
                                            fails ───┴──→ rollback
```

1. **Render.** Rows become an nginx configuration and an open-appsec policy.
   Pure: same rows in, byte-identical bytes out. No clocks, no randomness, no
   network — so a revision digest means something.
2. **Bundle.** The rendered files plus `bundle.json`: a manifest with a
   SHA-256 of every file. The digest is the revision's identity.
3. **Stage.** The bundle is written beside the live one, never over it.
4. **Validate.** `nginx -t` against the staged tree. A bundle that does not
   parse never becomes live, so a typo costs nothing.
5. **Activate.** The symlink moves and nginx reloads.
6. **Verify.** A known attack and a known-good request are sent through. The
   attack must be blocked **twice consecutively** — open-appsec loads policy
   asynchronously, so a single block can land while the previous policy is
   still in force.
7. **Record, or roll back.** Enforcement proven: the revision is `live`.
   Not proven: the previous bundle is restored and the revision is `failed`.
   A node that cannot prove it is blocking does not keep serving as if it were.

> Reaching a node is not the test. Blocking an attack is. A rollout that only
> checks for HTTP 200 will happily report success on a proxy that has stopped
> inspecting anything.

### Contract

- Protocol: HTTP/1.1 and HTTP/2, JSON, `/api/v1`.
- Auth: session cookie + `X-RPM-CSRF` header (browser), or
  `Authorization: Bearer` (machine). See [API.md](API.md).
- State: PostgreSQL 18. The only durable state. `rpm-core` holds nothing in
  memory that matters; kill it mid-rollout and the next start reconciles.
- Idempotent: applying an unchanged database is a no-op and renders the same
  digest.

### Replacing the interface

The API is the product; the built-in interface is its first client. No endpoint
exists only to serve it, and there is no private API behind it.

```bash
RPM_UI_ENABLED=false
```

`rpm-core` then answers `/api/v1/*` and returns 404 for everything else, which
leaves those paths free for your front end.

#### Where to put your front end

**Same origin — recommended.** Your own nginx, or a `location` on the proxy
itself, serves your files at `/` and passes `/api/v1/` through to `rpm-core`.
No CORS, no preflight, and cookie sessions keep working if you want them.

```nginx
server {
    server_name panel.example.net;

    location /api/v1/ {
        proxy_pass http://rpm-core:8081;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        root /srv/your-frontend;
        try_files $uri /index.html;     # client-side routing
    }
}
```

**Different origin.** Name it in `RPM_CORS_ORIGINS` — comma separated, each
with a scheme. `*` is refused, because it cannot be combined with credentials.
Preflights are answered and the origin is echoed rather than wildcarded.

#### How to authenticate

Two mechanisms. Pick one; do not mix them in the same client.

| | Session cookie | Bearer token |
|---|---|---|
| For | A browser signing a person in | Anything else |
| Carries | `HttpOnly`, `SameSite=Lax` cookie | `Authorization: Bearer rpm_…` |
| CSRF header | **Required** on every mutation | Not required, and not expected |
| Scopes | Whatever the person may do | `read` · `write` · `apply` |
| Second factor | TOTP or passkey | None — the token *is* the credential |

A bearer token is never attached automatically by a browser, so there is no
cross-site request to defend against. That is why the CSRF requirement applies
to cookies only.

```bash
docker exec rpm-core rpm-core token new my-frontend --scopes read,write --days 365
```

Shown once; only a SHA-256 hash is stored. `rpm-core token list` shows an
8-character prefix so a log line can be traced to a token without holding it.
`rpm-core token revoke my-frontend` takes effect immediately.

Grant `apply` separately — it is the only scope that changes what live traffic
hits.

#### The shape of every change

Writing to the API changes **intent**. Nothing reaches a node until `apply`.

```mermaid
sequenceDiagram
    autonumber
    participant F as your front end
    participant C as rpm-core
    participant A as rpm-agent
    participant N as nginx

    F->>C: POST /api/v1/hosts
    C-->>F: 201 {"id":4}
    Note over F,C: in the database — not live

    F->>C: POST /api/v1/apply
    C->>C: render · digest
    C->>A: stage bundle
    A->>A: verify every digest
    C->>A: validate
    A->>N: nginx -t
    alt will not parse
        A-->>C: failed
        C-->>F: nothing changed, on any node
    else parses
        C->>A: activate
        A->>N: reload
        A-->>C: activated
        C-->>F: {"revision":8,"state":"live"}
    end
```

Poll `GET /api/v1/nodes` for `reachable` and for drift — a node that
answers is not a node running what you gave it. `GET /api/v1/revisions` carries the per-node outcome of every rollout,
including which stage a failure reached.

Server-sent events are on the roadmap (`M7-5`); until then, poll. The built-in
interface polls every 15 s.

#### What your front end must handle

- **Unknown JSON fields are rejected** — a misspelled key is a 400, not a
  silent no-op.
- **`must_change_password`** — the API refuses everything except `/auth/me` and
  `/auth/password` until it is cleared. Not just the interface.
- **403 with a scope name** — the token lacks the scope the route needs.
- **An apply can succeed and still be a failure.** Check `ok` on each
  node, not the HTTP status.
- **`null` means leave alone, not remove.** A partial update must not wipe
  settings it never mentioned, so omitting `traffic` keeps whatever is
  stored. To switch shaping off, send `{"enabled": false}`.
- **Some operations report `not found` rather than failing loudly.** An
  update that matches nothing — wrong id, or an object in another
  organisation — answers 404. It never answers `ok` for a no-op.
- **`X-RPM-Organisation`** selects another organisation, and only a platform
  owner may send it. Everyone else is scoped to their own, always.
- **Live updates** are available on `GET /api/v1/stream` as server-sent
  events. They are notices, not data: refetch what changed. Polling still
  works if you would rather.

---

The protection surface itself -- which engine inspects a site, the
single disabled state, request bodies, skip paths against exemptions,
and feeding access logs to CrowdSec -- is in
[PROTECTION.md](PROTECTION.md).


## rpm-agent — the only writer

**Owns:** one proxy's configuration, its reload, and the truth about it.

Runs beside each proxy with the same filesystem. It is the only component that
writes there. `rpm-core` holds no SSH key, no Docker socket and no write path
to any node: compromise of the control plane cannot directly rewrite a proxy's
configuration, only ask an agent to, and the agent validates and verifies
before accepting.

| Endpoint | Does |
|---|---|
| `POST /v1/stage` | Receive a bundle, verify every digest in its manifest, write to staging |
| `POST /v1/validate` | `nginx -t` against the staged tree |
| `POST /v1/activate` | Move the symlink, reload, verify enforcement, roll back on failure |
| `POST /v1/rollback` | Restore the previous bundle explicitly |
| `GET /v1/status` | nginx version, live revision, observed WAF modes, when last verified |

Authenticated with `AGENT_TOKEN`. Every response names the stage it reached, so
a failure says *where* it failed rather than only *that* it did.

### Two nginx behaviours worth knowing

- **nginx opens its error log before parsing the configuration**, relative to
  the compiled-in prefix. Validating a staged tree without `-e` writes to the
  wrong place and fails for a reason that has nothing to do with your config.
- **On Alpine, `conf.d/` is the main context, not `http`.** Site configuration
  belongs in `http.d/`. Putting a `proxy_cache_path` in `conf.d/` fails with an
  error that does not mention either fact.

---

## rpm-proxy — data plane

Stock nginx from Alpine packages, plus the distribution's
own module packages: `stream`, `http-js` (njs), `cache-purge`, `headers-more`,
`geoip2`, `brotli`.

The one thing compiled from source is the open-appsec attachment, because
upstream ships it only as source or inside its own image — and the policy here
is that no third-party *application* image enters the build. It is compiled
against this exact nginx.

> A dynamic module records the nginx version and a signature of the build
> flags. nginx refuses to load one that disagrees. That is a feature: a module
> built against a different nginx cannot silently run against the wrong ABI.
> It also means **the attachment must be rebuilt whenever nginx is**.

### Request path

```
client → nginx → IP reputation → open-appsec inspection → cache lookup → upstream
                      │                   │
                 banned → 403        blocked → 403
```

Reputation is checked first, in njs, against decisions polled from CrowdSec
into a shared dictionary — a banned address should not reach the WAF, the
cache or the backend. It is enforced in the location block, not the
firewall, which is why a single site can opt out of it while the rest of
the fleet keeps it.

Inspection happens **before** the cache is consulted. A cached HIT is still
inspected — verified, because serving from cache around the WAF is the failure
mode nobody tests for.

---

## Load balancing

An upstream carries several backends. Available methods:

| Method | Use when |
|---|---|
| `round_robin` | Default. Even distribution, with per-backend weights |
| `least_conn` | Requests vary a lot in duration |
| `ip_hash` | A client must keep hitting the same backend |
| `hash` | Keyed on something you choose |

Per backend: `weight`, `backup` (only used when the others are down), `down`
(administratively out).

Health checking is **passive**: `max_fails` failures within `fail_timeout_s`
takes a backend out of rotation. Active probing is an nginx Plus feature, and
this stack does not pretend to have it.

---

## Database

PostgreSQL 18 from Alpine packages. Migrations are forward-only and run under
an advisory lock, so two instances starting together cannot both migrate.

**Nothing in the database is encrypted at rest.** Certificate private keys,
the ACME account key, DNS provider credentials, SMTP and CrowdSec passwords
and the GeoIP licence key are all stored as the service needs to read them
unattended. None is ever returned to a browser; all are readable by anything
that can read the database.

Most are now sealed before they are written: AES-256-GCM, a nonce per value,
behind the marker `rpmenc.v1.`, keyed from `DATA_ENCRYPTION_KEY`, which the
shipped compose file refuses to start without. The column list is
`core/internal/store/sealbackfill.go` and it is the authority — a credential
absent from it is still stored as the service reads it.

That raises the cost of a stolen database dump; it does not help against
anything that can read both the key and the database. Put encryption at rest
underneath PostgreSQL as well, and treat a dump as the secret it is. The
remaining edges, including the missing key-rotation path, are in
[SECURITY.md](SECURITY.md).

Backups taken by this product *are* encrypted, with a passphrase you supply
that is never stored beside them. That is a different key and it still works.

---

## What each part needs

| Part | Needs | Survives without |
|---|---|---|
| `rpm-core` | database | agents (shows them unreachable) |
| `rpm-agent` | its proxy's filesystem | the control plane — traffic keeps flowing |
| `rpm-proxy` | nothing at runtime | everything above it |
| `rpm-db` | its volume | — |

**A proxy keeps serving when everything above it is gone.** The control plane
is for changing configuration, not for serving traffic. Stop `rpm-core` and
the fleet carries on with what it already has.
