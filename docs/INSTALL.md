# Installation

Everything about getting RPM Improved running: the one-command path,
the manual one, building from source, and what to set before it faces
the internet.

The short version is in the [README](../README.md#quick-install). This
file is the specification.


## Upgrading

Run the same command from inside an existing installation:

```bash
cd rpm-improved
curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | sh
```

It notices the `compose.yaml` and `.env` already there, so it upgrades
that installation rather than nesting a new one underneath it. Your
`.env`, database, certificates and volumes are untouched; only the
images move. Add `-s -- --version 0.5.8` to land on a specific release
instead of the newest.

Equivalent, without fetching the script:

```bash
docker compose pull && docker compose up -d
```

Migrations are forward-only and run on first start of the new version,
so a downgrade is not a matter of changing the tag back. Take a backup
before a major move — `docker compose exec rpm-core rpm-core backup
create` — and read [UPGRADES.md](UPGRADES.md).

### Which script does that URL give you?

`main` is the newest *script*, which installs the newest *release*.
They are separate things, and either can be pinned:

| What you want | How |
|---|---|
| newest of both | the command above |
| a fixed release, newest script | `… \| sh -s -- --version 0.5.8` |
| both fixed | fetch `…/rpm_improved/v0.5.8/install.sh` and pass `--version 0.5.8` |

A release tag's copy of the script is frozen at that release, so it is
the one to use when an install has to be reproducible.


## Adding another proxy frontend

**Fleet → Add a frontend**, in four steps: name it, prepare the host,
reach it, add it. The new machine generates its own key and never sends
it anywhere — the panel hands you a token and one command to run there.

The whole process, what the machine needs, and what each refusal means:
**[Adding a proxy frontend](FRONTENDS.md)**.


## Reaching the panel, and then publishing it

The panel is published on **loopback only** — `127.0.0.1:81` on the host
that runs it. That is deliberate: it is the administrator interface, and
Docker publishes ports by writing DNAT rules that are evaluated *before*
your firewall's INPUT chain, so a port opened here would ignore ufw and
firewalld entirely.

**Ports 80 and 443 serve the sites you proxy, not the panel.** Opening
`http://your-host/` before you have configured anything answers 404,
which is nginx saying it has no site for that name — not a fault.

### First sign-in, over a tunnel

From your own machine:

```bash
ssh -N -L 8080:127.0.0.1:81 you@your-host
```

Then open **http://127.0.0.1:8080/** and create the first administrator.
It owns the installation.

### Then give it a permanent address

The panel is an ordinary upstream, so publish it the same way you publish
anything else — this is also the quickest way to see the thing working:

1. **Proxy Hosts → New**, domain `rpm.example.com` — whatever name points
   at this host.
2. Forward to **`rpm-core`** on port **`8081`**, scheme `http`. That name
   resolves on the internal network; it is the panel you are looking at.
3. **Save**, then **Apply**.
4. Give it a certificate: **Certificates → New**, Let's Encrypt, that
   domain. Port 80 must be reachable from the internet for http-01.
5. Put an **access list** in front of it, or a client certificate. It is
   an administrator interface on the open internet otherwise.
6. While you are here, give the refusal page somewhere to send people.
   A visitor stopped by the WAF sees a reference and, if you set these,
   a button that files a review request:

   ```
   RPM_UNBLOCK_FORM=true
   RPM_UNBLOCK_URL=https://rpm.example.com/unblock
   ```

   Both, or neither — the button only appears when the URL is set, and
   the endpoint only answers when the form is on. `/unblock` is served
   by `rpm-core` itself, so the address is the panel's own name with
   `/unblock` on the end.

   One caution the variable's own documentation repeats: it has to be
   an address **a blocked visitor can still reach**. Someone refused on
   `shop.example.com` can reach the panel's name; someone refused on
   the panel itself cannot, and for them the link goes nowhere. Filing
   a request does not unblock anybody — it records one, and a person
   decides.

After the first apply the proxy restarts once, by itself, to pick up the
configuration it was given — it starts on the image's own configuration
when no bundle exists yet, and a reload cannot change which file nginx
reads. It comes back within a few seconds.

Once that is live you can close the tunnel and use the name.

---

## What the installer does

`install.sh` is deliberately boring and readable — 180 lines of shell
you are invited to read before running. In order, it:

1. **Checks the machine can run it** before writing anything: Docker
   present and responding, the Compose *plugin* (not the old
   `docker-compose` script), `curl` or `wget`, `openssl`, and the two
   ports free. A failure here leaves nothing behind, not even an empty
   directory.
2. **Fetches one release** — `compose.yaml` and `.env.example` from the
   same archive, so the two files that must agree cannot come from
   different releases.
3. **Generates the three secrets** that release needs, writes them to
   `.env` with mode 600, and never prints them.
4. **Pulls the five images and starts them.**
5. **Waits for the panel to answer** before saying it worked. The
   database migrates on first boot, so the containers are up a little
   before the panel is.

Run it again in the same directory and it keeps your `.env` untouched
and upgrades the images.

### Options

| Option | What it does |
|---|---|
| `--version 0.5.8` | a specific release instead of the newest |
| `--dir /opt/rpm` | somewhere other than `./rpm-improved` |
| `--http-port 8080` | publish HTTP on another port |
| `--https-port 8443` | publish HTTPS on another port |
| `--no-start` | set everything up, start it yourself |

### The ports, and one consequence

`PROXY_HTTP_PORT` and `PROXY_HTTPS_PORT` change what is published on
the host. Inside the container nothing moves: certificates, redirects
and the ACME challenge are all written for 80 and 443.

**Moving port 80 breaks http-01 issuance.** Let's Encrypt reaches
port 80 on the standard port or not at all, so a non-standard HTTP
port means using DNS-01, or putting something in front that forwards
to it.


## What it writes

```
rpm-improved/
├── compose.yaml      from the release, unmodified
└── .env              mode 600, three generated secrets
```

Three variables are required, and the stack refuses to start without
them rather than starting in a half-configured state:

| Variable | What it is |
|---|---|
| `DATA_ENCRYPTION_KEY` | seals certificate keys, two-factor seeds and stored credentials. Must decode to exactly 32 bytes — `openssl rand -base64 32` |
| `DB_PASSWORD` | PostgreSQL. Interpolated into a URL, so avoid `+`, `/` and `=`; `openssl rand -hex 24` is safe |
| `RPM_VERSION` | which release to run. The archive ships it already filled in |

**Back up `.env` somewhere other than beside the database.**
`DATA_ENCRYPTION_KEY` opens every sealed value; lose it and they
cannot be read back, and a backup holding both the key and the
database protects neither.


## Doing it by hand

If you would rather see each step:

```bash
mkdir rpm-improved && cd rpm-improved
curl -fsSLO https://github.com/alessiobravi/rpm_improved/releases/latest/download/rpm-improved-deploy.tar.gz
tar xzf rpm-improved-deploy.tar.gz
openssl rand -base64 32    # DATA_ENCRYPTION_KEY in .env
openssl rand -hex 24       # DB_PASSWORD in .env
docker compose up -d
```

Then open the panel and create the first administrator. It owns the
installation.

Pulling the images first, to see what arrives:

```bash
docker pull ghcr.io/alessiobravi/rpm-core:latest
docker pull ghcr.io/alessiobravi/rpm-proxy:latest
docker pull ghcr.io/alessiobravi/rpm-agent:latest
docker pull ghcr.io/alessiobravi/rpm-db:latest
docker pull ghcr.io/alessiobravi/rpm-crowdsec:latest
```

| image | what it is |
|---|---|
| `rpm-core` | the control plane, API and interface, one binary |
| `rpm-proxy` | stock nginx with the open-appsec attachment |
| `rpm-agent` | the only thing that writes to a proxy |
| `rpm-db` | PostgreSQL, configured for this workload |
| `rpm-crowdsec` | reputation, optional |

Every tag is also a digest, and each release lists them. Pin the
digest for a fleet that cannot move underneath you.

## Running it headless

**The interface ships on.** `RPM_UI_ENABLED` defaults to `true`, and only
the literal string `false` turns it off, so a fresh installation serves
the panel without being told to. Set it to `false` to run headless,
where the API is served and nothing else — for anyone replacing the
front end with their own, which [the API guide](API.md#bring-your-own-front-end)
covers. Nothing about the API changes either way.


## Building it yourself instead
Nothing here needs the registry. Every image builds from this repository with
no vendored binaries and no third-party application images — see
[ADR-012](adr/0012-we-build-every-image-we-ship.md) for why that rule
exists:

```bash
git clone https://github.com/alessiobravi/rpm_improved
cd rpm_improved
cp .env.example .env     # then fill in the two secrets above
docker compose -f deploy/compose.yaml up -d --build
```

## Before you expose it
`.env.example` documents **every variable the code reads**, with its default
and what breaks when it is wrong — and keeps a separate, clearly marked list
of what is not implemented yet, so you never configure something that does
nothing. `rpm-core` validates its own configuration at startup and refuses to
start on a bad value, naming the variable.

> **Docker bypasses your firewall.** It publishes ports by writing DNAT rules
> that are evaluated *before* the INPUT chain, so a published port ignores ufw
> and firewalld entirely. `deploy/host/rpm-docker-firewall.sh` installs the
> DOCKER-USER rule that Docker actually honours. It refuses to run on an empty
> allow list rather than installing a rule that allows everyone.

---

## Versions: newest, not pinned

Every image builds against whatever the distribution ships **today**.
Alpine is followed at `latest`, and packages — nginx, Go, Node, the
PostgreSQL client — are installed without a version. There is no
list of blessed versions to bump, because there is no list.

That is a deliberate security choice, and it costs something, so the
trade is worth stating plainly:

- **What it buys.** A security rebuild reaches the image on the next
  build instead of whenever somebody remembers. A pin is invisible
  once written: the build keeps succeeding, because the superseded
  package stays in the index, and nothing says the version is behind.
  This project had exactly that — nginx sat on a superseded build,
  and CI was content.
- **What it costs.** Two builds of the same commit, far enough apart,
  are not byte-identical. A built image is still immutable and still
  pinned by digest wherever it is deployed; it is the *build* that is
  not reproducible.
- **How the breakage is caught.** CI builds all five images on every
  push and again weekly, so a new upstream version is exercised
  within a week of shipping, against the full test suite. A build
  that breaks on a new release is the point, not an accident.

Three things stay pinned, because each names a **choice** rather than
a version to sit on. `scripts/check-pins.sh` enforces the rule and
fails CI on anything else:

| Pinned | Why |
|---|---|
| `postgresql18` | A database major version. Moving needs a dump and restore, so it is a decision, not a bump. |
| `ATTACHMENT_SHA`, `OPENAPPSEC_SHA` | Third-party source compiled into these images. A commit id is the only thing that makes that build verifiable — following a branch would mean compiling whatever appeared there today. |
| `RPM_VERSION` | This product's own version, stamped into the binary. |

The same job prints what each build actually resolved to, so any
image can be traced back to the versions it was made from.

If you need reproducible builds more than you need this, pin
`ALPINE_VERSION` to a release in your own fork — everything else
follows from it.
