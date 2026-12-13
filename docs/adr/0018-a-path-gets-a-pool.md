# ADR-018 — A routed path gets a pool, not a single backend

**Status:** accepted · 2026-11-25

## What was there

`proxy_host_location` has existed since migration 0002, modelled on
NginxProxyManager: one `forward_host` and one `forward_port` per path.

Nothing read it. Not the loader, not the API, not the renderer — and the
dead code went three layers deep: the table, a `model.Location` type, and
a block in `proxy_host.conf.tmpl` that referenced its fields. The
template block never ran because `Locations` was always empty, so its
reference to columns that had been restructured stayed invisible until
the feature started working and the first apply failed on it.

That is the shape of dead code worth naming: it does not merely sit
there, it holds a stale contract that nothing can test.

## The decision

A routed path carries a full `Upstream`, not a host and a port.

Routing `/api` to one machine while `/` has a weighted pool behind it
would mean the `/api` path goes down by itself while the rest of the
site stays up around it — which hides an outage rather than showing one.
Backup servers, weights, `max_fails` and the retry policy all apply per
route.

## What is refused

- `/` as a prefix route: it would duplicate the site's own `location /`,
  and nginx refuses a duplicate location.
- Two routes claiming the same match. nginx takes the first and ignores
  the rest, so the others look configured and never serve — the same
  failure the host-level conflict detector exists to catch.
- A regex containing `{`, `}`, `;` or a newline. Same class as the
  snippet escape in ADR-016: a pattern that closes its own block lets
  everything after it be read as configuration.
- A pool with no primary. All-backup is "no live upstreams" and nginx
  will not load it.

## Ordering

Routes render longest path first, exact matches leading. nginx resolves
the longest prefix regardless of file order and an exact match beats
every prefix, so this changes no behaviour — the file simply reads the
way the matching works.

## Measured

Three backends, `/` to web-a and `/api` to a pool of web-b and web-c:

```
/roottest    -> web-a only
/api/rpmtest -> web-b and web-c, evenly
/health      -> web-c only  (exact match)
web-b stopped: 12/12 /api requests still served by web-c
```
