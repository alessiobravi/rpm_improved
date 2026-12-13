# Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's [private vulnerability reporting][pvr] on this repository:
**Security → Report a vulnerability**. It is private between you and the
maintainer, and it gives us a place to talk before anything is public.

[pvr]: https://github.com/alessiobravi/rpm_improved/security/advisories/new

## What to expect

| | |
|---|---|
| First reply | within 5 working days |
| Assessment | within 14 days, with whether it is accepted and a rough severity |
| Fix | by severity; a release that fixes a reported issue says so in its notes |
| Credit | by name or handle, as you prefer, unless you ask for none |

There is no bounty. This is one person's project.

## Supported versions

The newest release. There is no long-term branch: a fix lands on `main` and
in the next release.

## What is in scope

Anything in this repository, and the images built from it:
`rpm-core`, `rpm-proxy`, `rpm-agent`, `rpm-db`, `rpm-crowdsec`.

Out of scope, because they are somebody else's and should go to them:
nginx, open-appsec, CrowdSec, PostgreSQL and Alpine. If a vulnerability in
one of those is made worse by how this project configures it, that *is* in
scope — tell us.

## Known characteristics

Read [docs/SECURITY.md](../docs/SECURITY.md) before reporting — it describes
how the system behaves today and where each part is heading, so you can tell
quickly whether you have found something new. The short version:

- **Inspection yields to availability** once the window elapses —
  500&nbsp;ms by default, tunable in **Settings → Inspection window**.
- **A reload has a brief window before enforcement resumes.** Bounded and
  explained in [ADR 0011](../docs/adr/0011-reload-opens-a-waf-gap.md).
- **Sealing at rest activates when `DATA_ENCRYPTION_KEY` is set**, which
  the shipped compose file requires. Key rotation is planned.
- **Log-based banning is verified as far as bucket-filling**; the final
  threshold crossing is documented in
  [PROTECTION.md](../docs/PROTECTION.md) as pending a public-address test.

A report confirming one of these is appreciated and will be closed as
documented. A report showing one of them behaves *differently* than described
is exactly what we want to hear about.
