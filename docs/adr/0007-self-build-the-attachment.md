# ADR-007 — We compile the open-appsec attachment ourselves

**Status:** accepted · 2026-11-23 · **revised** the same day after ADR-009

## Original decision
Base `rpm-proxy` on the upstream attachment image pinned by digest, with a self-build as a CI
escape hatch.

## Revised decision
**Self-build is the primary path.** CI compiles the attachment from `openappsec/attachment` against
whichever nginx we ship, on every nginx release. The upstream image is a reference build we diff
against, never the base.

## Why the revision
nginx refuses to load a module built for a different patch version. From `src/core/ngx_module.c`,
`ngx_add_module()`:

```c
if (module->version != nginx_version)  -> "version %ui instead of %ui" -> NGX_ERROR
if (signature mismatch)                -> "is not binary compatible"   -> NGX_ERROR
```

`NGX_MODULE_V1` embeds `nginx_version` (e.g. `1030004`) in every module struct. nginx.org pins its
own module packages to the exact nginx version for the same reason.

Therefore: basing on upstream's image makes **our nginx patch cadence theirs**. When nginx ships a
security fix we would either wait for their rebuild or drop the WAF — the same trap as before, in
a faster-moving form.

## Empirically confirmed, 2026-11-23

Built the attachment from source (commit `4c88f638`) against stock nginx 1.30.4 on an amd64
Debian 13 host. It compiles and loads: `nginx -t` passes with the module as line 1 of nginx.conf.

The negative test (`scripts/test-version-guard.sh`) took that exact module and loaded it on other
nginx releases:

```
nginx 1.30.3: module ... version 1030004 instead of 1030003  -> refused
nginx 1.29.6: module ... version 1030004 instead of 1029006  -> refused
```

**A single patch release apart is enough to be refused.** The constraint is not theoretical and
the release gate is not ceremonial.

Also learned: the build produces **six** shared libraries, not the two upstream's image ships
(`libnano_attachment.so`, `libnano_attachment_util.so`, `libosrc_compression_utils.so`,
`libosrc_nginx_attachment_util.so`, `libosrc_shmem_ipc.so`, `libshmem_ipc_2.so`). The module has a
hard `DT_NEEDED` on `libshmem_ipc_2.so`. We copy the whole `build_out/lib/` directory rather than
guess which subset is required.

## Consequences
We own a compile step and its build dependencies. In exchange, patch latency is ours to control.
`scripts/verify-attachment.sh` is gate 1 of the release gate and fails loudly on a mismatch.
