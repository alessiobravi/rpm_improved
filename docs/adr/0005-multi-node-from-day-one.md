# ADR-005 — Multi-node from day one

**Status:** accepted · 2026-11-23

## Decision
The reload agent speaks authenticated HTTP/2 with mTLS. Bundles ship over the wire. Node identity
is a client certificate from an internal CA that rpm-core owns.

## Rationale
A shared-volume unix-socket design is simpler, but retrofitting a network protocol later means
rewriting the reload path, adding an internal CA and re-testing every failure mode.

## Consequences
Phase 2 costs a few extra days. High availability becomes a deployment choice rather than a
rewrite. Rollout is staged: validate on all nodes, then activate serially with a health gate.
