<p align="center">
  <img src="brand/lockup.svg#gh-light-mode-only" alt="RPM Improved — reverse proxy manager improved" width="560">
  <img src="brand/lockup-dark.svg#gh-dark-mode-only" alt="RPM Improved — reverse proxy manager improved" width="560">
</p>

# RPM Improved

*by Alessio Bravi*

A reverse proxy manager for nginx built around what is actually on the
box rather than what was asked for. Every change is rendered from the
database, validated with `nginx -t`, staged beside the live
configuration and activated atomically — and if anything fails along
the way, the previous configuration is restored and the revision is
recorded as failed.

Each proxy reports what it is really running, so a hand-edit on one
node is caught and named rather than quietly diverging.

Stock nginx at the edge, from distribution packages. Protection from **CrowdSec**
or **open-appsec**, chosen per site, with request bodies genuinely
inspected. Let's Encrypt issuance and renewal, multi-node fleets, and
an interface compiled into a single Go binary.

<p align="center">
  <img alt="licence MIT" src="https://img.shields.io/badge/licence-MIT-16181A?style=flat-square">
  <img alt="nginx" src="https://img.shields.io/badge/nginx-stock%20packages-15803D?style=flat-square">
  <img alt="images" src="https://img.shields.io/badge/5%20images-0%20critical%20%C2%B7%200%20high-15803D?style=flat-square">
  <img alt="api" src="https://img.shields.io/badge/API-first%20%C2%B7%20headless%20ready-15803D?style=flat-square">
</p>

> **Reaching a node is not the test. Blocking an attack is.** A rollout
> that only checks for HTTP 200 will happily report success on a proxy
> that quietly stopped inspecting anything.

## Quick install

Needs Docker with the Compose plugin, and ports 80 and 443 free.

```bash
curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | sh
```

`bash` or `zsh` work the same way — the script is POSIX shell and is
tested on all three:

```bash
curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | bash
curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | zsh
```

It checks the machine, fetches the newest release, generates the three
secrets into a `.env` it never prints, starts five containers, and
waits until the panel answers. Then open `http://<this-host>/` and
create the first administrator — it owns the installation.

Options go after `-s --`:

```bash
curl -fsSL .../install.sh | sh -s -- --http-port 8080 --https-port 8443
curl -fsSL .../install.sh | sh -s -- --version 0.9.0
curl -fsSL .../install.sh | sh -s -- --dir /opt/rpm
```

**Back up the generated `.env` somewhere else.** Its
`DATA_ENCRYPTION_KEY` opens every certificate key and stored
credential in the database.

> That URL is the `main` branch, so it is always the newest *script* —
> which then installs the newest *release*. Pin both if you want a
> fixed install: fetch `.../rpm_improved/v0.9.0/install.sh` and pass
> `--version 0.9.0`.
>
> It is piped straight into a shell, which runs code from the internet
> as you. If you would rather look first, that is the same URL in a
> browser, or `curl -fsSLO` it and run it from disk.

## Updating

Stand in the installation and run the same command:

```bash
cd rpm-improved
curl -fsSL https://raw.githubusercontent.com/alessiobravi/rpm_improved/main/install.sh | sh
```

It recognises an existing installation, leaves your `.env`, database
and certificates alone, pulls the newer images and restarts onto them.
To move to a specific release instead of the newest, add
`-s -- --version 0.9.0`.

Just the images, without fetching the script again:

```bash
docker compose pull && docker compose up -d
```

Read [UPGRADES.md](docs/UPGRADES.md) before a major move — migrations
are forward-only, so take a backup first:
`docker compose exec rpm-core rpm-core backup create`.

## What it looks like

<p align="center">
  <img src="docs/images/dark-flow-animated.png#gh-dark-mode-only"
       alt="The request path for one site, animated: the proxies that answer for it,
            each stage in order, traffic changing colour as it passes each check,
            where it is refused, and the backends it ends at">
  <img src="docs/images/light-flow-animated.png#gh-light-mode-only"
       alt="The request path for one site, animated: the proxies that answer for it,
            each stage in order, traffic changing colour as it passes each check,
            where it is refused, and the backends it ends at">
</p>

That is one site's **request path**, drawn from the same data that renders the
nginx configuration — so it cannot drift from what the proxies are doing.

Reading it left to right: the internet, the two proxies that answer for this
name, the stages a request passes through in the order they apply, and the
backends it ends at. The dots are requests travelling it, and their colour
says how far each has got — blue before anything has looked at it, red while
nothing has filtered it, green once it has passed every check. Watch one
change colour as it crosses a stage: that is the whole idea. Where a stage can turn a request
away, that outcome hangs below it in red.

Two things that diagram tells you at a glance and a list of settings never
would. **Nothing reaches a backend uninspected** — the traffic turns green
only after WAF Inspection, and both that and IP Reputation can refuse with
a 403. And `/api` and `/health` have backends of their own that the main pool
never serves, which is exactly the sort of thing that gets forgotten during
an incident.

> **[See more of it in action &rarr;](docs/IN-ACTION.md)** — the attack map, a
> single attack explained, reviewing a change before it ships, and choosing
> protection.

---

## What it does

- **Proves a rollout, or undoes it** — render, validate, stage,
  activate, attack on purpose, roll back on failure. Drift detection
  names a hand-edit on any node. [More](docs/FEATURES.md)
- **Protection per site** — CrowdSec or open-appsec, one engine per
  host, tagged by mode, with request bodies inspected through a mirror
  because `auth_request` cannot carry one. The inspection window is a
  setting. [More](docs/PROTECTION.md)
- **Certificates that renew themselves** — Let's Encrypt issuance with
  the transcript kept, http-01 and DNS-01. [More](docs/FEATURES.md)
- **Reputation and country rules** — CrowdSec decisions enforced in the
  proxy, the proxy's own access logs fed back to it over syslog.
  [More](docs/PROTECTION.md)
- **Multi-node from day one** — one site across several proxies, each
  getting only what is placed on it; drain one for maintenance without
  taking the site down. [More](docs/FRONTENDS.md)
- **Several customers on one installation** — separate configuration,
  people and protection per tenant, three roles, and a platform owner who
  decides what each tenant may switch on and which engines it runs on.
  [More](docs/TENANCY.md)
- **API first** — every screen is the public API; the interface can be
  replaced entirely. [More](docs/API.md)
- **Built from packages** — five images, no vendored binaries, no
  third-party application images. [ADR-012](docs/adr/0012-we-build-every-image-we-ship.md)

## Adding a second proxy

A **frontend** is one nginx serving your sites. A fresh installation has
one; adding more is how you survive losing a machine, serve two
regions, or take a proxy out for maintenance without the sites going
with it.

**Fleet → Add a frontend** walks it through in four steps. The one worth
knowing in advance: the new machine **generates its own private key and
never sends it anywhere**. The panel gives you a token good for fifteen
minutes and one use; the machine uses it to have a certificate signed,
writes it, and starts. Then you place sites on it and apply.

What it needs: Docker, the ability to reach this control plane once, and
port 9443 reachable **from** the control plane afterwards — configuration
travels that way, so a frontend behind NAT cannot join a fleet yet.

**[Adding a proxy frontend — the whole process →](docs/FRONTENDS.md)**

## Documentation

| | |
|---|---|
| [Installation](docs/INSTALL.md) | the installer, doing it by hand, building from source, what to set before exposing it |
| [Adding a proxy frontend](docs/FRONTENDS.md) | what happens when you add one, what the machine needs, what each refusal means |
| [What it does, in detail](docs/FEATURES.md) | the long version of the list above, and what is proven |
| [Protection](docs/PROTECTION.md) | what inspects a request, the inspection window, skip paths, exemptions, feeding CrowdSec |
| [SIEM and XDR](docs/SIEM.md) | forwarding events to Wazuh or any collector that reads a file, and letting it act |
| [The country database](docs/GEOIP.md) | where it comes from, keeping it current, and what each feed costs |
| [Security](docs/SECURITY.md) | what is stored, what leaves the installation, how each part behaves and where it is heading |
| [API](docs/API.md) | authentication, worked examples, bringing your own front end |
| [Endpoints](docs/ENDPOINTS.md) · [Environment](docs/ENVIRONMENT.md) | generated from the source: 209 routes, 67 variables |
| [Engines](docs/ENGINES.md) | how the control plane, agent and data plane fit together |
| [In action](docs/IN-ACTION.md) | the screens, and what each one is for |
| [Upgrades](docs/UPGRADES.md) · [Backup](docs/BACKUP.md) | moving between versions, and getting your data back |
| [Importing from NPM](docs/IMPORT-FROM-NPM.md) | reading an NginxProxyManager database directly |
| [Monitoring](docs/zabbix.md) | an optional Zabbix kit, read-only |
| [Roadmap](docs/ROADMAP.md) · [Decisions](docs/adr/) | what is planned, and why things are the way they are |
| [Maintaining](docs/MAINTAINING.md) | for whoever cuts releases — not needed to run this |

## Versions

Every image builds against whatever the distribution ships today —
Alpine at `latest`, packages installed without a version. A security
rebuild reaches the image on the next build rather than whenever
somebody remembers to bump a pin. The trade, stated in full, is in
[Installation](docs/INSTALL.md#versions-newest-not-pinned).

`:latest` always points at the newest release. Pin a version, or a
digest, for a fleet that cannot move underneath you — every release
lists its digests.

## Security

Found something? **Please do not open a public issue.** Use GitHub's
private vulnerability reporting: [report a vulnerability](https://github.com/alessiobravi/rpm_improved/security/advisories/new).
What to expect, what is in scope, and what is already documented:
[SECURITY.md](.github/SECURITY.md).

How the product handles your data, and how each part behaves today:
[docs/SECURITY.md](docs/SECURITY.md).

## Disclaimer

**Provided "as is", without warranty — you use it at your own risk.**
It sits in front of your sites and decides what reaches them. Read
[docs/SECURITY.md](docs/SECURITY.md) before putting it in front of
anything you care about.

## License

MIT. See [LICENSE](LICENSE).

---

<p align="center">
  <sub>MIT · nginx BSD-2-Clause · open-appsec Apache-2.0 · see <a href="NOTICE">NOTICE</a></sub>
</p>
