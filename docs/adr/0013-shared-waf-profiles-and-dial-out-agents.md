# ADR-013 — Shared WAF profiles, and agents that dial out

**Status:** accepted · 2026-11-23

## Context

A review of an operating panel managing a few hundred sites across several proxy
nodes surfaced two structural decisions that are better than what this project
had, and that get harder to adopt the longer they are left.

## Decision 1 — WAF protection is a shared, named profile

Per-host practice settings do not survive scale. At three hundred sites, "which
sites block high-confidence attacks?" becomes unanswerable, and changing a
policy means editing hundreds of rows.

Protection is therefore a small set of **named profiles** — each with a mode, a
minimum confidence, a plain-language description written for an operator under
pressure, and a count of the sites on it. A host points at a profile. The
existing per-host policy row remains as an **override** for the rare site that
genuinely needs one, so the common case is a profile and the exception is still
possible.

The descriptions are part of the design, not decoration. "Blocks high-confidence
attacks; the standard profile for a site in production" tells an operator what
will happen. `minimum_confidence: high` does not.

## Decision 2 — the node agent dials OUT to the control plane

ADR-005 has rpm-core connect *in* to each node's reload agent over mTLS. That
requires every proxy to expose an inbound port to the control plane, which fails
behind NAT, fails behind a firewall the proxy's operator does not control, and
makes every node an inbound attack surface.

**Reverse it: the agent opens an outbound mTLS connection to the control plane
and holds it.** Bundles, validate and activate commands travel down that
connection; status and enforcement results travel up.

- A proxy needs **no inbound port at all**. Its only listening sockets are 80,
  443 and the loopback probe.
- It works unchanged behind NAT, in another provider, or on a customer's own
  hardware.
- The control plane stops needing routable addresses for its fleet, so adding a
  node becomes handing out a client certificate rather than arranging firewall
  rules.

Node identity is still a client certificate from the internal CA, so the
authentication model is unchanged — only the direction of the TCP connection
moves.

## Consequences

The agent's HTTP surface becomes a multiplexed stream, which is more code than a
listening server. That cost is paid once; the inbound-port requirement is paid
by every node forever, and in the deployments that matter most — a proxy in
someone else's network — it cannot be paid at all.

The current listen-mode agent stays supported for single-host deployments where
both run on the same machine, because it is simpler to debug.
