# ADR-012 — We build every image we ship, from packages, on a current base

**Status:** accepted · 2026-11-23 · extends ADR-007 and ADR-009

## Context

The stack was assembling third-party application images: `ghcr.io/openappsec/agent`,
`ghcr.io/openappsec/nginx-attachment`, `crowdsecurity/crowdsec`, `postgres`, `traefik/rpm-lab-echo`.
A trivy scan of what was actually running:

| image | CRITICAL | HIGH |
|---|---|---|
| `rpm-proxy:dev` (nginx 1.30.4 base) | 6 | 33 |
| `ghcr.io/openappsec/agent:1.1.36` | 3 | 35 |
| `traefik/rpm-lab-echo:v1.10` | 1 | 25 |

Five of the six criticals in our own image were **nginx 1.30.4**, fixed in 1.30.6 and 1.30.7. We
were three patch releases behind on the component this project exists to keep patched, because the
version had been inherited from somebody else's image rather than chosen.

The agent's 38 findings are worse: that image is not ours to fix. Waiting for a vendor rebuild is
the exact dependency that stranded the NPM deployment.

RPM Improved is also meant to be **redistributed** from our own registry. Shipping other people's
images is not redistribution, it is re-hosting someone else's supply chain.

## Decision

1. **Every image in the stack is `rpm-*`, built by us, published from our registry.**
2. **The only third-party image we start `FROM` is the OS base** (Alpine, or Debian where a
   component is not packaged for Alpine). No prepared application images.
3. **Software comes from distribution packages**, not from source, wherever a package exists.
   Packages carry the distribution's security maintenance, which is the point.
4. **`apk upgrade` runs at build time** before anything is installed. Base images lag package
   fixes, and we would rather ship a current userland than a byte-identical stale one. The exact
   resulting package set is recorded in the SBOM CI produces.
5. **Compiling from source is an exception that must be justified per component**, allowed only
   where upstream publishes no package.
6. **CI fails the build on CRITICAL or HIGH** in an image we publish, not CRITICAL alone.

## Per-component position

| component | how it is built | note |
|---|---|---|
| `rpm-proxy` | Alpine package `nginx` + module packages | Alpine 3.24 ships **nginx 1.30.7** with `--with-compat`, `auth_request`, `realip`, `v2`, `v3`, `stream`, `stub_status`, `sub`, `threads` — everything we need |
| open-appsec attachment | **compiled** | No package exists anywhere. Upstream ships source or its own image. Forced exception. |
| `rpm-agent` (open-appsec agent) | **compiled** | Same: no package. Upstream's README documents `cmake && make install && make package`. Forced exception. **Build status: in progress** — see the correction note below. |
| `rpm-crowdsec` | Debian package | CrowdSec is **not** in Alpine's repositories; it has an official Debian repo. |
| `rpm-db` | Alpine package `postgresql18` | 18.7 in Alpine 3.24 main. |
| `rpm-core`, `rpm-ui`, `rpm-lab-echo` | our own source | Ours by definition. |

## Correction, same day

An earlier revision of this ADR claimed a from-source build of the agent had been "verified
working". It had not. The probe Dockerfile piped its build steps into `tail` inside the `RUN`
instruction:

```dockerfile
RUN cmake ... 2>&1 | tail -30
RUN make -j"$(nproc)" install 2>&1 | tail -40
```

A pipeline's exit status is the status of its **last** command, so `tail` succeeding masked
`cmake` failing. The real error was `Could NOT find GTest` — upstream lists GTest and GMock as
dependencies and the package list omitted them.

The same mistake appeared in the build driver, which recorded `EXIT=$?` after piping `docker
build` into `tail` and so reported success for two builds that had failed.

Rule taken from this: **never pipe a build step into a pager inside `RUN`, and never read `$?`
after a pipeline** unless you mean `PIPESTATUS`. A build system that cannot fail is as useless as
a WAF that cannot block — the same lesson as ADR-010 and ADR-011, in a different costume.

## Result, measured 2026-11-23

| image | before | after |
|---|---|---|
| `rpm-proxy` | 6 CRITICAL, 33 HIGH (nginx 1.30.4 from a vendor image) | **0 CRITICAL, 0 HIGH** (nginx 1.30.7 from Alpine packages) |
| test upstream | 1 CRITICAL, 25 HIGH (`traefik/whoami:v1.10`) | **0 CRITICAL, 0 HIGH** (`rpm-lab-echo`, our Go on scratch) |

`rpm-proxy` is 60.9 MB and carries the attachment compiled against its own nginx, plus the module
packages Alpine ships: `cache_purge`, `geoip2`, `headers_more`, `njs`, `brotli`, `stream`.

Since zero is demonstrably reachable, CI now fails on **CRITICAL or HIGH**, not CRITICAL alone.

## A bonus the package route brought

Building from Alpine packages gives the proxy **more** than the official nginx image did:
`nginx-mod-http-cache-purge` (which closes the hard cache-purge gap the plan had listed as a
limitation), `nginx-mod-http-geoip2` (geo-blocking, previously flagged as awkward),
`nginx-mod-http-js` (njs for ADR-008 Phase 5c), `headers-more`, `brotli` and `vts`.

It also surfaced `nginx-mod-http-lua`, which **reopens ADR-008**: the official CrowdSec nginx
bouncer may be usable on stock nginx after all, without a rebuilt nginx. That is recorded as an open
question, not a decision.

## Consequences

We own patch latency for everything we ship, which is the whole point. We also own the licence
obligations of what we redistribute; NOTICE enumerates them.

---

## Correction, 2026-11-25 — CrowdSec moved to Alpine

This ADR recorded `rpm-crowdsec` as a Debian-package build, because
"CrowdSec is **not** in Alpine's repositories". That was true of Alpine's
main and community repositories, and wrong about `edge/testing`, which
packages the same release.

The Debian build worked and scanned at **56 HIGH** — every one unfixed, and
50 already present in `debian:trixie-slim` before anything was installed.
Four images at 0/0 and one at 56 is not a standard, it is an exception
people stop noticing. The Alpine build of the same version scans clean and
is 387 MB against 719 MB.

The cost is an `alpine:edge` base, so a rebuild is not reproducible across
time. That cost is reproducibility of the BUILD; a built image is still
immutable and still pinned by tag and digest wherever it runs.
`crowdsec/Dockerfile.debian` is kept beside it, working, for anyone who
needs a stable channel more than they need those findings gone.

## Correction, 2026-11-25 — the deployment had not caught up

`deploy/compose.yaml` was still pulling `ghcr.io/openappsec/agent`,
`postgres`, and `crowdsecurity/crowdsec` long after this ADR was accepted
and after all three were being built here. The policy was right and the
file had simply not been updated, which made the README's claim of no
third-party application images false for anyone who deployed from it.

It now uses `rpm-agent`, `rpm-db` and `rpm-crowdsec`. One third-party image
remains, `cs-firewall-bouncer`, and it is opt-in behind its own profile:
upstream ships a Go binary and an image, no package exists, and nothing
else depends on it. Its comment in the file says so.
