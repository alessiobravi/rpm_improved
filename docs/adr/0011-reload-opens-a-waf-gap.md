# ADR-011 — `nginx -s reload` opens a WAF enforcement gap

**Status:** accepted · 2026-11-23 · amends ADR-005 · **re-measured 2026-12-21, see the end**

## What was measured

Phase 1 gate 6. Two reloads, 200 attack requests each at 250 ms intervals, against a stack in
`prevent` mode that blocks 6 of 6 attacks at rest:

```
reload A:  1/200 requests UNPROTECTED   gap at 611ms
reload B: 17/200 requests UNPROTECTED   gap from 273ms to 4852ms
```

During the window, attacks are proxied to the upstream with **200**. Clean traffic is unaffected
throughout, so nothing looks wrong: nginx answers, the config is live, the container is healthy.

The attachment log shows the mechanism — on reload the new workers log
`Reconfiguring the local NGINX attachment state` and re-register with the agent while the old
workers run `fini worker`. Requests landing on a new worker before it has its configuration are
served without inspection. The size of the gap varies run to run, which is why a single probe
after a reload usually passes: our first gate-6 check sampled once at t=4s and missed it, and a
later single sample at t=0 hit an old worker and passed. Only sub-second polling exposes it.

This is inherent to the attachment's worker handover, not to our self-built module.

## Why this matters more than it first appears

The entire control plane is "render bundle → `nginx -s reload`". Adding a proxy host reloads.
Changing a header reloads. **Certificate renewal reloads** — automatically, unattended, on a
schedule. Left alone, this design would silently drop WAF protection for several seconds every
time ACME renewed a certificate at 03:00.

## Decision

1. **Reloads are serialised and drained.** ADR-005's health-gated rollout
   already moves node by node, so the gap is never open on the whole
   fleet at once.
2. **The gap is documented rather than hidden.** It is a property of
   reloading nginx with an inspection attachment, not a defect this
   project introduced, and an operator sizing a fleet deserves to know
   it exists.

### What was decided here and later removed

This ADR originally added a post-reload gate: the agent sent a
synthetic attack at a loopback-only location and refused to call an
activation good until the attack was blocked, rolling the change back
if it was not.

That gate was removed before the first public release. An apply that
undoes itself — for a check the operator did not ask for at that
moment — is a surprise in the one place a surprise is least welcome,
and the rollback could fight a legitimate change rather than help it.
The measurement below still stands; the mitigation does not.

## The recurring lesson

This is the third time in Phase 1 that the system reported success while not protecting traffic:
a v1beta2 policy that parsed but never applied (ADR-010), a `custom-response` setting that is
accepted and ignored, and now a reload that leaves nginx healthy and the WAF absent. **Liveness is
not enforcement.** Reaching a node and a node still inspecting are different facts, and only one of them is answered by asking for a page. That remains true would fail
if protection were gone, and must never infer it from configuration existing.

---

## Re-measured — 2026-12-21

The behaviour has changed, in both directions, and this page said the
opposite of what now happens.

Same method: requests at 100 ms intervals against a stack in `prevent`
mode, across a real configuration change on an unrelated host.

```
attacks across a reload:    0 of 90 served 200    (none unprotected)
                           33 of 90 refused
clean traffic across one:  36 of 90 refused       window t+0.48s .. t+6.54s
                           33 of 90 refused       window t+0.48s .. t+6.30s
control, no apply:          0 of 60 refused
```

**The enforcement gap is closed.** Nothing was proxied through
uninspected. The paragraph above saying attacks are served with 200
during the window no longer describes the product.

**Clean traffic is no longer unaffected.** It is refused — empty
replies, not slow ones — for about six seconds, on every host the node
serves, not only the host that changed. "Clean traffic is unaffected
throughout" was true when written and is now false; it is left in place
above rather than quietly edited, because a measurement is a record of
what was seen on a day.

So the trade moved: requests are no longer let through unprotected, they
are dropped. For a WAF that is the safer failure, and for availability
it is a worse one. Both facts belong in front of anyone deciding whether
this is ready for their traffic, and the second one is not currently
anywhere else in the documentation.

Decision 1 above still holds and matters more now: rollout is serialised
node by node, so the six seconds is never open on the whole fleet at
once — on a single-node installation, which is what the install guide
describes, there is no second node to carry the traffic.

Certificate renewal still reloads, unattended, on a schedule.
