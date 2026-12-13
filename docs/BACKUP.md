# Backup and restore

## What is at stake

The database **is** the control plane. Bundles are re-rendered on the next
apply, the GeoIP database can be downloaded again, and the proxies hold
nothing that is not derived from it.

Lose it and you lose:

| | |
|---|---|
| Certificate **private keys** | stored in the database, in the clear |
| Every user account | including TOTP secrets and passkey credentials |
| Access-list credentials | the htpasswd entries behind basic auth |
| DNS provider credentials | the token that can change your DNS |
| Hosts, routing, placements | which site runs where, and how |
| WAF profiles and exceptions | every tuning decision anyone made |

Re-issuing certificates is not a plan: Let's Encrypt allows five duplicate
certificates per week, so a rebuild of any size stops partway and waits.

That inventory is why an archive is encrypted rather than merely put
somewhere safe. **An unencrypted dump of this database grants its holder
every certificate you have.**

---

## Taking one

```bash
export RPM_BACKUP_PASSPHRASE='…'
docker exec -e RPM_BACKUP_PASSPHRASE rpm-core \
  rpm-core backup create /var/lib/rpm/backups/$(date +%F).rpmbak
```

The passphrase is read from the environment or `--passphrase-file`, never
from an argument — an argument lands in the shell history and in every
`ps` on the machine.

It is written to a `.partial` name and renamed only on success, so an
interrupted run never leaves something that looks like a backup.

### What is in the file

A short **plaintext header** — format, when, which version, which schema,
and row counts — then the encrypted body. The header exists so you can
identify an archive without unlocking it:

```bash
docker exec rpm-core rpm-core backup inspect /path/to/file.rpmbak
```

Row counts are the cheapest possible check that the right database was
dumped. "4 hosts" when you expected 400 is worth noticing before you need
the archive rather than after.

### The encryption

AES-256-GCM, with the key derived from your passphrase by Argon2id at
parameters deliberately heavier than the login ones — a login happens while
someone waits; an archive is opened once, by someone who already expects to.

A **zero-length frame marks a complete archive**. Without that marker a
truncated file — a full disk, a killed process — would restore silently as
far as it got, which is worse than failing.

There is no recovery if the passphrase is lost, by us or by anyone. Keep it
somewhere other than beside the archive.

---

## Restoring

```bash
docker exec -e RPM_BACKUP_PASSPHRASE rpm-core \
  rpm-core backup restore /path/to/file.rpmbak --force
docker exec rpm-core rpm-core migrate
```

Then **apply**, so the proxies are rendered from the restored state rather
than continuing on whatever they last received.

Two refusals, both deliberate:

- **A newer schema into an older binary.** The dump would load and then
  every query would meet a column it has never heard of — a failure that
  looks like corruption rather than like running the wrong version.
  Upgrade `rpm-core` first.
- **Overwriting a populated database** without `--force`. The commonest
  restore disaster is restoring onto the wrong one.

Everyone signs in again afterwards: sessions belonged to the data that was
replaced.

---

## How often, and where

Nothing here schedules anything — that belongs to whatever already runs
your jobs, and a scheduler of our own would be one more thing to watch.

A reasonable shape:

```cron
17 3 * * *  docker exec -e RPM_BACKUP_PASSPHRASE rpm-core \
              rpm-core backup create /backups/rpm-$(date +\%F).rpmbak
```

Two things worth more than the frequency:

**Keep one copy off the machine.** A backup on the same disk survives a
mistake and not a disk.

**Restore it somewhere, on purpose, before you need to.** An untested
backup is a belief, not a backup. Bring up an empty database, restore into
it, and sign in. The lab is for exactly this.
