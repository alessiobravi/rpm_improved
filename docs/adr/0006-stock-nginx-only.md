# ADR-006 — Stock official nginx only

**Status:** accepted · 2026-11-23

## Decision
The data plane is the official nginx image plus the open-appsec attachment as a dynamic module.

## Evidence
`ghcr.io/openappsec/nginx-attachment` is itself built FROM the official nginx Alpine image —
`LABEL maintainer=NGINX Docker Maintainers`, nginx.org apk packages, njs 1.0.0, ACME module 0.4.1 —
with one injected line: `load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;`.
open-appsec on stock nginx is already a solved problem.

## Consequences
CrowdSec's Lua bouncers are unusable — see ADR-008. njs is available, which matters there.
The attachment must be compiled per nginx version — see ADR-007.
