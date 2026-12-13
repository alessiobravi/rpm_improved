# Zabbix integration

An optional kit that lets Zabbix watch RPM Improved's own work: whether
configuration is reaching the proxies, whether they have drifted, whether
certificates renew, whether backups happen, and how hard each site is being
attacked. RPM Improved runs the same without it. Everything is in
[`contrib/zabbix/`](../contrib/zabbix/README.md): a template, a collector script,
an agent configuration fragment and the SQL for a read-only role.

## What it reports

| Item | Per | Alarms when |
|---|---|---|
| Days until the certificate expires | site | under 14 days (warning), under 7 (high) - both adjustable |
| Whether the backend answered, and how quickly | site | it stopped answering |
| Attacks recorded in the last minute | site | over 60 a minute for 5 minutes - adjustable |
| Whether the name still resolves to this fleet | site | it does not |
| Proxies enabled, and how many stopped reporting | fleet | one goes unseen for 3 minutes |
| Proxies whose configuration has drifted from the applied revision | fleet | any |
| Revisions staged and not applied | fleet | any stay staged for an hour |
| Revisions that failed to apply | fleet | any in the last day |
| An apply trial waiting to roll back | fleet | - (graphed) |
| Time since the last successful backup | fleet | over 48 hours (warning), over 7 days (high) |
| Result of the latest backup attempt | fleet | the latest attempt failed |
| Certificates near expiry, and ones whose renewal errored | fleet | any |
| Age of the GeoIP database, as built by its publisher | fleet | over 120 days |
| Failed sign-ins in the last 15 minutes | fleet | they stay at 5 or more for 15 minutes |
| Attacks refused and recorded in the last hour | fleet | - (graphed, so a burst is visible afterwards) |
| Unblock requests nobody has answered | fleet | one waits a day |
| The collector itself | - | it cannot reach the database, or a counter cannot be read |

Sites are discovered automatically: adding one to RPM Improved puts it under
monitoring within the discovery interval. Disabled sites are deliberately not
discovered - items for a site nobody is serving would be permanently stale and
would alarm about nothing.

## How it connects

```mermaid
flowchart LR
    server["Zabbix server"] -->|"polls"| agent["Zabbix agent<br/>on the Docker host"]
    agent -->|"runs"| collector["zbx-rpm.sh"]
    collector -->|"docker exec, read-only role"| db[("RPM Improved<br/>PostgreSQL")]
```

The collector runs on the Docker host next to RPM Improved and reads the
database through `docker exec`. The database needs no published port, and Zabbix
never talks to RPM Improved's API at all - no token to issue, none to leak.

## What it can and cannot read

The collector's database role is granted the individual columns it counts. It
can read that a certificate expires on a date, that a backend answered in so
many milliseconds, that an attack was recorded against a site and whether it was
refused, and that a sign-in failed. It **cannot** read private keys, certificate
bodies, session tokens, API tokens, password hashes, SMTP or CrowdSec
credentials, the GeoIP file, the URI or body of any request, or the contact
details on an unblock request. Both sides of that are asserted against a real
database, not assumed.

Future tables are not readable either: the role's default privileges are
revoked, so a table added by a later migration stays unreadable until somebody
grants it on purpose.

A counter the collector cannot read - a grant that is missing, a column that was
renamed, a query that timed out - reports `-1` and raises an alarm of its own.
It never reports a reassuring `0`.

## Two numbers that mean less than they look

**An enormous age is a sentinel, not a reading.** The backup age and the
certificate countdown report about 31 years when the thing has never happened or
does not apply. For backups that makes staleness triggers fire, which is correct:
a backup that has never run is the problem, not the absence of one. For a site
with no certificate it means the opposite - plain HTTP is not a fault - so the
expiry triggers compare against a threshold that an enormous value passes
happily.

**The GeoIP age is when the database was built, not when it was uploaded.** A
file fetched this morning can be a year stale, and the number that matters for
"will this put a visitor in the right country" is the build date.

## What you need

- RPM Improved with the bundled PostgreSQL (`deploy/`)
- Zabbix server 7.0 or later, and the Zabbix agent (or agent 2) on the Docker host
- On that host, permission for the agent to run the collector with `docker exec`
  - through a narrow `sudoers` rule, not membership of the `docker` group, which
    is root on the host by another name

## Setting it up

Five steps, each detailed in the kit's
[installation guide](../contrib/zabbix/README.md#installation):

0. fetch the kit onto the Docker host (it is in the repository, not in the images);
1. create the read-only role from `sql/zbx_monitor.sql`, with a password of your own;
2. install the collector script on the Docker host;
3. add the agent configuration fragment and restart the agent;
4. import the template in Zabbix and link it to the host.

The thresholds are macros on the template. Why each item is built the way it is -
including the two queries that would look right and could never report a failure
- is in the kit's [design notes](../contrib/zabbix/docs/design-notes.md).

## A contract for integrations

The columns this kit reads are part of what a release promises. A change to any
of them, or to the meaning of a state value it compares against, says so in the
changelog under **Monitoring**. The kit's design notes give the queries to
confirm the grants still hold after an upgrade.
