# Upgrades

The design goal: when upstream ships a patch, you can pull and deploy it the same day.

## The constraint everything else follows from

nginx embeds its exact version in every dynamic module and refuses to start on a mismatch —
`src/core/ngx_module.c`, `ngx_add_module()`:

```c
if (module->version != nginx_version) {
    "module \"%V\" version %ui instead of %ui"   -> NGX_ERROR
}
if (ngx_strcmp(module->signature, NGX_MODULE_SIGNATURE) != 0) {
    "module \"%V\" is not binary compatible"     -> NGX_ERROR
}
```

So the open-appsec attachment must be **recompiled for every nginx patch release**. If we shipped
someone else's prebuilt attachment image, our nginx patch cadence would be theirs — which is the
failure that created this project. We compile it ourselves, in CI, every time.

## Release model

| | |
|---|---|
| Version | One `RPM_VERSION` across every image we publish |
| Tags | `2.4.1`, `2.4`, `2`, `stable`, `edge`, plus `2.4.1-nginx1.30.5` for exact pinning |
| Arch | linux/amd64 only — `openappsec/agent` has no arm64 build (verified 2026-11-23) |
| Supply chain | cosign-signed, SBOM, SLSA provenance, CI fails on a critical CVE |
| Pins | `versions.yaml` is the only place an upstream version is written |

## How a patch reaches you

1. `upstream-watch` runs daily, finds a new nginx, and opens a PR editing `versions.yaml`.
2. `proxy-image` rebuilds the attachment against that nginx and runs the release gate.
3. Green gate → images published and the PR is mergeable. Red gate → previous `stable` stays, alert fires.
4. Your Updates screen shows the new version with its changelog and CVE severity.

**Patch latency** — hours from upstream release to a published, gate-passed image — is tracked in
CI and printed in every release note.

## The release gate

Nothing is tagged `stable` until all of this passes:

1. the attachment loads on this nginx build (`scripts/verify-attachment.sh`)
2. `nginx -t` on a representative generated bundle
3. prevent mode blocks a known attack
4. a clean request returns correct status, headers and body
5. `proxy_cache` HIT/MISS sequence is correct
6. SIGHUP reload leaves the attachment working
7. njs loads; `auth_request` allows and denies correctly
8. HTTP/2 and HTTP/3 handshakes succeed
9. no shared-memory or FD leak after a sustained run

## Applying an upgrade

**Single node**
```bash
sed -i 's/^RPM_VERSION=.*/RPM_VERSION=0.2.0/' deploy/.env
docker compose -f deploy/compose.yaml pull
docker compose -f deploy/compose.yaml up -d
```
Container recreation costs a few seconds of downtime. Migrations run automatically at core
startup behind an advisory lock, after an automatic pre-migration dump.

**Multi-node** — zero downtime. Upgrade one node, health-probe, then the next, using the same
health gate as a config rollout. Driven from the Updates screen.

**Who pulls the image.** Containers cannot restart themselves without the Docker socket, and the
control plane is not allowed to hold one. In order of preference:

1. *(default)* the Updates screen shows what is available and generates the exact commands;
2. an opt-in `rpm-updater` sidecar per node that holds socket access, reachable only by core over
   mTLS, with a narrow allowlist of actions;
3. your own automation against the release feed.

Never a control plane with a Docker socket.

## Restarting a proxy host

**Restart the proxy after its agent, not with it.** The nginx
attachment registers against shared memory the agent owns, and
restarting the agent underneath a running nginx leaves the attachment
holding a stale handle: nginx serves normally, health is green, the
configuration on disk is correct, and **nothing is inspected**.

`docker compose restart` does this every time, because it restarts
containers in place and does not honour `depends_on`. Use
`docker compose up -d`, which does, or restart the proxy afterwards:

```bash
docker compose up -d                 # honours dependencies
docker restart <proxy container>     # after any agent restart
```

The panel catches it either way — the node reports the WAF modes it is
actually observing, which can differ from the configuration on disk.
Check the Fleet screen after any restart, or `GET /api/v1/nodes`.

---

## Compatibility across components

- **Agent protocol version.** Core declares the range it supports; a node outside it is refused
  with a clear message rather than sent a bundle it would misparse.
- **Bundle schema version** is embedded in every bundle.
- **Expand/contract migrations**, forward-only, with one minor version of backward compatibility —
  so core and nodes may be upgraded in either order within a minor.
- **Per-node nginx capability matrix.** The renderer will not emit a directive a node's nginx does
  not support (`http3 on;` needs >= 1.25.0), so a mixed-version fleet mid-upgrade renders correctly.

## Rollback

Pin the previous `RPM_VERSION` and redeploy. The pre-migration dump covers the schema. Both the
previous version and the dump location are printed in every release note.
