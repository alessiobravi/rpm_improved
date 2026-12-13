# ADR-014: one address, one person, one organisation

**Status:** accepted

## Status
Accepted, 2026-11-25.

## Context

The schema carried `tenant_id` nearly everywhere from the start, so the
system looked multi-tenant. Nothing enforced it. Sessions resolved to a
single configured tenant, several service methods resolved their own, and
a handful of user-management statements acted on an id with no tenant
check at all.

With one organisation none of that is visible. With two, it is the whole
product.

## Decision

**An email address identifies one person, globally.** The old key was
`(tenant_id, email)`, which permitted the same address in two
organisations -- and sign-in has only an address to go on, so it picked
whichever row the planner returned. An ambiguous login is not something to
leave in place, and asking people to type an organisation name before
their password is a worse answer than one account per person.

The migration refuses to run if duplicates already exist, naming them.
Which account to keep is not a decision a migration can make.

**The tenant comes from the signed-in user**, never from configuration. A
platform owner -- a role distinct from owner, who owns one organisation --
may act in another by naming it in a header. Nobody else can, whatever
they send.

**Service methods that serve requests take a tenant as a parameter.** Four
of them resolved their own, which meant they served whatever the server
was configured with, for everybody. Making it a parameter turned a silent
data leak into a compile error at every one of seven call sites.

## Consequences

Background loops -- alerts and health -- still run for a single tenant.
That is a gap, not a leak: they do less than they should rather than more.
Recorded here rather than left to be discovered.

The CLI is deliberately above tenancy. It already requires shell access on
the host and exists for when nobody can sign in, so its listing crosses
organisations. The function is called `AllUsers` rather than `Users` so it
cannot be reached for by accident from a request handler.
