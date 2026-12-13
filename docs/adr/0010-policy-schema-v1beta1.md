# ADR-010 — Generate open-appsec policy as v1beta1, and always verify it applied

**Status:** accepted · 2026-11-23 · supersedes the v1beta2 assumption in ADR-006 and PLAN §5.2

## Context

The plan assumed rpm-core would render the declarative local policy in **v1beta2**, the newest
schema, because `config/linux/v1beta2/` is what upstream documents.

Phase 1 gate 3 says otherwise. With agent `1.1.36` in a Docker local-managed deployment:

| Policy schema | `cpnano -s` → Policy load status | `Last policy update` | Attacks blocked |
|---|---|---|---|
| v1beta2 (upstream's own `config/linux/v1beta2/prevent` shape) | **Success** | **None** | 0 of 6 |
| v1beta1 (upstream's `deployment/docker-compose/envoy` shape)  | Success | `2026-11-23T16:04:52` | **6 of 6** |

Under v1beta2 the agent reported success, the attachment registered, shared-memory ring queues
were created — and the HTTP transaction handler received **zero transactions**, logging
`assetId=''`. Every attack returned 200.

This was reproduced on **upstream's own `ghcr.io/openappsec/nginx-attachment:1.1.36` image**, so it
is not a defect in our self-built attachment. Variants tried under v1beta2, all failing the same
way: with and without `specificRules`, `host: "*"` and a literal host, read-only and writable
`/ext/appsec`, clean agent state, and `cpnano --apply-policy` (which answers *"This option is not
yet supported"* in 1.1.36).

## Decision

1. **rpm-core generates v1beta1 policy** for the pinned agent version.
2. The policy generator is **schema-version aware**. The target schema is a property of the agent
   version in `versions.yaml`, not a constant in the renderer.
3. **Every rollout verifies the policy actually applied** by reading `Last policy update` from the
   agent and failing if it is `None`. This is a release-gate check *and* a runtime health check.
4. The UI surfaces "policy applied at `<timestamp>`" per node, and alarms when a node reports a
   policy that never took effect.
5. Re-test v1beta2 on each agent bump. When it activates correctly, migrate — the schema is
   richer. Until then, v1beta1 is what demonstrably protects traffic.

## Why point 3 matters more than the schema choice

The dangerous part was never that v1beta2 failed. It is that it failed **silently and
successfully**: a green status, a registered attachment, and a WAF protecting nothing. Any
reverse-proxy manager that reports "WAF: prevent" on that state is lying to its operator. Parsing
a policy and enforcing a policy are different facts and must be reported as different facts.


## Update — per-host modes are now emitted and verified

The original decision deferred `specific-rules`, so a bundle used the
strictest mode any enabled host asked for. That is fail-safe in the sense of
erring towards blocking, but it meant the per-host profile shown in the panel
was not the mode in force: a host set to detect was silently preventing, and
no screen said so.

`specific-rules` is now emitted, one rule per DOMAIN rather than per host --
open-appsec matches on the Host header, so a host serving three names needs
all three named or the rest fall through to the default.

Verified empirically rather than by reading the schema, which is the whole
point of this ADR. Two hosts on one node, one prevent and one detect, same
attack:

    second.example.com  prevent  attack 403   clean 200
    lb.example.net      detect   attack 200   clean 200

The default policy remains the fallback for anything not named, including the
default site.


## Update — exceptions attach only to the default policy

A third instance of the same failure, found the same way.

`specific-rules` entries accept an `exceptions:` key, render without
complaint, and silently ignore it: the agent compiled
`{"rulebase":{"exception":[{"context":"Any()","exceptions":[]}]}}` — an empty
list — while the policy on disk plainly named one. Nothing logged a warning.

Exceptions are referenced from `policies.default` and nowhere else. Per-host
scoping is therefore expressed as a `hostName` **condition on the exception**
rather than as a placement, and every condition field is a LIST: a scalar
parses cleanly and matches nothing.

Verified against the agent:

    second.example.com  ?q=<sqli>      200   exempt
    second.example.com  ?other=<sqli>  403   other parameters still protected
    lb.example.net      ?q=<sqli>      403   the exception is host-scoped

The lesson is now three for three: in this schema, *accepted* and *in force*
are different things, and only a real request through a real proxy tells them
apart.
