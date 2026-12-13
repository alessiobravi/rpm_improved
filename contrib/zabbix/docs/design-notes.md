# Design notes

Why each part is built the way it is. Mostly these are notes about things that
look right and are not.

## 1. Why the database and not the API

RPM Improved has a perfectly good authenticated API, and monitoring through it
would need a token with read access to everything the panel shows — including
certificate bodies and credentials — stored in plain text on the monitoring
host, and renewed when it expires.

The database route needs a role that can read sixty-odd columns and nothing
else, no published port, and no token at all. A monitoring integration should
not be the most privileged credential in the deployment.

## 2. Why `-1` and never `0`

Every counter reports `-1` when it could not be read: a grant missing after an
upgrade, a column renamed, a query that timed out.

The tempting alternative is to report `0` and let the trigger stay quiet. That
is the worst possible behaviour: a monitoring system that cannot see reports
"nothing wrong" in exactly the same words it uses when there is nothing wrong.
The template alarms on `-1` so the failure is visible as a failure.

## 3. A query that looks right and can never report a failure

The obvious way to count proxies that are not enforcing:

```sql
-- WRONG
SELECT count(*) FROM node n
  JOIN node_deployment d ON d.node_id = n.id
 WHERE n.enabled AND NOT d.enforcing;
```

This counts *deployments*, not proxies, so a proxy that was non-enforcing once
last March counts forever, and a proxy whose latest deployment is non-enforcing
counts once per historical row. The item is either permanently alarming or
wildly overstated, and both read as noise until somebody turns the trigger off.

The collector takes the latest deployment per node and asks about that one:

```sql
SELECT count(*) FROM node n
 WHERE n.enabled AND EXISTS (
   SELECT 1 FROM node_deployment d
    WHERE d.node_id = n.id
      AND d.id = (SELECT max(id) FROM node_deployment WHERE node_id = n.id)
      AND NOT d.enforcing);
```

## 4. The second one: backups that succeed and never finish

```sql
-- WRONG
SELECT (last_error IS NULL)::int FROM backup_schedule;
```

A schedule whose last run failed, and which has not run since, keeps whatever
`last_error` was cleared to. Worse, a schedule that has *never run* has no error
either, so a deployment where backups were configured and never once executed
reports a cheerful `1`.

The collector compares timestamps instead — `last_ok_at >= last_run_at` — so
"succeeded" means the most recent attempt is the one that worked. The age item
covers the never-ran case separately, with a sentinel large enough to trip the
staleness trigger.

## 5. Sentinels, and why two items treat them oppositely

Both the backup age and the certificate countdown return roughly 31 years when
the thing has not happened. The triggers read them in opposite directions on
purpose:

- **Backup age** — an enormous value is *worse* than any real value, and the
  trigger fires. A backup that never ran is the problem.
- **Certificate days** — an enormous value means the site has no certificate.
  That is plain HTTP, not a fault, so the `<` comparison passes it silently.

Using `NULL` for both would have been cleaner and would have made every
comparison unknown, which Zabbix treats as no data, which looks like the
collector is broken. A number that is deliberately out of range is honest about
being a sentinel while still being a number.

## 6. Discovery excludes disabled sites

A disabled site is not being served, so its backend check will fail forever and
its certificate will expire unwatched and unremarked. Discovering it creates
items that alarm about a site nobody is running, and the usual response is to
disable the trigger — which also disables it for the sites that matter.

Re-enabling a site brings it back within the discovery interval.

## 7. Why the attack rate is per minute and the trigger waits five

The item counts the last full minute, because that is the unit a burst happens
in: a five-minute average hides a thirty-second flood entirely.

The trigger then requires five consecutive minutes over the threshold, because
a single scan is not an incident and paging somebody for one is how alerting
gets muted. RPM Improved has its own per-site alert for the same condition; this
one exists so the fleet's monitoring sees it in the same place as everything
else, and so the threshold can differ from the operator-facing one.

## 8. Confirming the grants after an upgrade

A migration can rename a column the role was granted. The grant does not follow
it, and the item starts reporting `-1`. To check all of them at once:

```sh
for k in probe nodes_down nodes_total waf_not_enforcing pending_changes \
         failed_applies trial_armed backup_age backup_result certs_expiring \
         certs_failing logins_failed attacks_blocked attacks_detected \
         unblock_open geoip_age; do
  printf '%-18s %s\n' "$k" "$(/usr/local/bin/zbx-rpm.sh $k)"
done
```

Any `-1` is a grant to re-apply by re-running `sql/zbx_monitor.sql`, which is
written to be safe to run again.

And the other half — that it still cannot read what it should not:

```sh
docker exec -i -e PGPASSWORD=... rpm-db psql -U zbx_monitor -d rpm -At \
  -c 'SELECT cert_pem FROM certificate LIMIT 1'   # must be: permission denied
```
