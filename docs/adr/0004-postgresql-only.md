# ADR-004 — PostgreSQL only

**Status:** accepted · 2026-11-23

## Decision
PostgreSQL is the only supported database. No SQLite option.

## Rationale
Real migrations, real concurrency (the UI, ACME renewals, the log collector and the policy
generator all write), JSONB for policy documents, and an append-only audit trail. A dual code path
would have to be tested forever.

## Consequences
Slightly heavier for a single-node homelab install. Accepted: it is one more container in a stack
that already has several, and open-appsec's own tuning service wants Postgres anyway.
