# ADR-002 — Go for the control plane

**Status:** accepted · 2026-11-23

## Decision
`rpm-core` is Go: a single static binary embedding lego (ACME), the config templates and the built
UI assets.

## Rationale
Small hardened container, low memory, strong typing for the config renderer, and an embedded ACME
client instead of shelling out to certbot. The reload agent is Go for the same reasons and shares
the protocol types.

## Consequences
NPM's Node backend cannot be copy-pasted; its templates and provider catalogue are ported by hand.
Accepted — those are data, not logic.
