# ADR-015: the backup is encrypted, and it is a CLI command

**Status:** accepted

## Status
Accepted, 2026-11-25.

## Context

There was no backup. `pg_dump` appeared nowhere in the repository, and the
existing export covered profiles, hosts and exceptions only.

What the database actually holds is worse than that gap suggests:

- Certificate **private keys**, stored in `certificate.key_ref` as PEM, in
  the clear.
- Every account, with TOTP secrets and passkey credentials.
- Access-list credentials, DNS provider tokens, placements, routing.

Losing it means re-issuing every certificate into Let's Encrypt's limit of
five duplicates per week, and re-entering every secret by hand.

## Decision

**Encrypted, always.** AES-256-GCM with the key derived by Argon2id at
parameters heavier than the login ones — a login happens while someone
waits; an archive is opened once by someone who expects to. An
unencrypted dump of this database is a file that grants its holder every
certificate the installation has, and making encryption optional means
someone will take the unencrypted path at 2 a.m.

**pg_dump, not our own SQL.** It is the authority on dumping Postgres and
tracks the server's features. A hand-rolled dump loses a column silently
the first time a migration adds one — and the loss shows up only when the
backup is needed.

**A CLI command, not an API endpoint.** A route that produces this file
would have to be perfectly guarded forever. The command needs shell access
on the host, the same bar as the account-recovery commands.

**The passphrase is never an argument.** Environment or file only: an
argument lands in the shell history and in every `ps` on the machine.

**A plaintext header.** Format, time, version, schema and row counts, so an
archive can be identified without being unlocked. It carries nothing
secret, and "4 hosts" when you expected 400 is the cheapest check that the
right database was dumped.

**A completion marker.** A zero-length frame ends a finished archive.
Without it, a file truncated by a full disk restores silently as far as it
got, which is worse than failing.

## Two refusals

Restoring a **newer schema into an older binary** is refused: the dump
would load and then every query would meet a column it has never heard of,
a failure that looks like corruption rather than like running the wrong
version.

Restoring over a **populated database** needs `--force`. The commonest
restore disaster is restoring onto the wrong one.

## What testing it changed

The restore was written to check the target's schema version first. That
check queried `schema_migrations` directly, so against an **empty**
database it failed with "relation does not exist" — blocking precisely the
case the feature exists for. An empty database now answers 0.

That bug survived writing, reading and compiling. It died the first time a
database was actually destroyed and the archive restored into the hole.

## Consequences

The lab had no setup script: it had been assembled by hand over weeks. A
destructive test ran before its backup step was verified, and took the
fixture with it. `scripts/lab-fixture.sh` now rebuilds it from nothing, and
the test refuses to touch a database unless a real archive exists first.

One thing that destruction demonstrated for free: with the control-plane
database entirely gone, **both proxies kept serving**. They run from the
last bundle they accepted and need nothing from the control plane to keep
answering. That is the design working, and it means a lost database is an
administrative emergency rather than an outage.
