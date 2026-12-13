# Importing from NginxProxyManager

RPM reads a **database dump**, not a live NPM installation. One command
on the old host, one upload here, and nothing in between needs
credentials or network access from one to the other.

## Taking the dump

NPM on SQLite, which is the default:

```sh
sqlite3 /data/database.sqlite .dump > npm.sql
```

NPM pointed at MySQL:

```sh
mysqldump -u npm -p npm > npm.sql
```

Both produce `INSERT` statements, which is all this reads. No SQL engine
is linked into RPM to do it — a permanent increase in attack surface for
something anyone runs once is a poor trade.

## Looking before leaping

```sh
curl -H "Authorization: Bearer $TOKEN" \
     -X POST https://rpm.example/api/v1/import/npm/plan \
     --data-binary @npm.sql
```

The plan writes nothing. It reports what it found, what already exists
here under the same name, and what cannot come across. Read it before
running the apply — the decisions are the interesting part.

```sh
curl -H "Authorization: Bearer $TOKEN" \
     -X POST https://rpm.example/api/v1/import/npm/apply \
     --data-binary @npm.sql
```

Nothing reaches a proxy until you apply, exactly as with any other
change made here.

## What comes across

Proxy hosts with their backends, websocket and exploit-blocking flags,
HTTP/2, advanced configuration, and **per-path locations** — NPM's
`locations` column maps onto RPM's own per-path routing, so a site that
sent `/v2` elsewhere keeps doing so. Redirections, dead hosts, streams,
and access lists with their address rules.

## What does not, and why

**Certificates.** NPM keeps its private keys on the old host's
filesystem under `/data/custom_ssl` and `/etc/letsencrypt`, not in the
database. A dump cannot contain them. Request a certificate here for
each name, or upload the key and chain.

A host that had **force SSL** on is imported with force SSL and HSTS
**off**, and the apply says so by name. Dropping a host over a flag
would lose it entirely; importing it while claiming it is as secure as
it was would be worse. Issue a certificate, then turn both back on.

**Access-list passwords.** NPM stores a bcrypt hash. A hash cannot be
re-encoded into another scheme, so users arrive without passwords and
the list will admit nobody until each is given one. The apply names how
many.

**NPM user accounts.** Roles and password hashes do not map onto this
model. Create people here.

**Soft-deleted rows.** NPM keeps a host in the table after you delete it
in its interface, flagged `is_deleted`. Those are skipped — importing
them would resurrect every site the operator ever removed.

## Running it twice

Safe. A host whose name already exists here is skipped rather than
merged or duplicated: two hosts claiming one name means nginx serves the
first and silently ignores the rest.
