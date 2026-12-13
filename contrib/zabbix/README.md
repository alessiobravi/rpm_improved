# Zabbix kit for RPM Improved

A template, a collector, an agent fragment and a read-only database role.
Optional: RPM Improved runs the same without any of it.

Start with [the overview](../../docs/zabbix.md) for what it reports and why.
This file is the installation.

```
contrib/zabbix/
  README.md                                this file
  agent/rpm-improved.conf                  UserParameters for the agent
  scripts/zbx-rpm.sh                       the collector
  sql/zbx_monitor.sql                      the read-only role
  templates/rpm-improved-by-zabbix-agent.yaml
  docs/design-notes.md                     why each item is built the way it is
```

## Installation

Everything happens on the Docker host that runs RPM Improved, except the last
step.

### 0. Fetch the kit

It lives in the repository, not in the images.

```sh
git clone --depth 1 https://github.com/alessiobravi/rpm_improved
cd rpm_improved/contrib/zabbix
```

### 1. Create the read-only role

Pick a password of your own. The role is granted the individual columns the
collector counts and nothing else.

```sh
docker cp sql/zbx_monitor.sql rpm-db:/tmp/
docker exec -i rpm-db psql -U rpm -d rpm \
  -v pw="'a-password-of-your-own'" -f /tmp/zbx_monitor.sql
```

Confirm what it can and cannot see:

```sh
docker exec -i -e PGPASSWORD='a-password-of-your-own' rpm-db \
  psql -U zbx_monitor -d rpm -At -c 'SELECT count(*) FROM proxy_host'    # a number
docker exec -i -e PGPASSWORD='a-password-of-your-own' rpm-db \
  psql -U zbx_monitor -d rpm -At -c 'SELECT cert_pem FROM certificate'   # permission denied
```

The second must fail. If it does not, the grants did not apply.

### 2. Install the collector

```sh
install -m 0755 scripts/zbx-rpm.sh /usr/local/bin/zbx-rpm.sh
```

If your container or database is not named `rpm-db` / `rpm`, say so once:

```sh
cat >/etc/default/zbx-rpm <<'CONF'
RPM_CONTAINER=rpm-db
RPM_DB=rpm
RPM_USER=zbx_monitor
CONF
```

Check it answers:

```sh
/usr/local/bin/zbx-rpm.sh probe        # 1
/usr/local/bin/zbx-rpm.sh discovery    # JSON, one entry per enabled site
```

### 3. Let the agent run it

The collector needs `docker exec`. Grant that one command rather than adding
`zabbix` to the `docker` group — that group is root on the host by another name.

```sh
cat >/etc/sudoers.d/zabbix-rpm <<'CONF'
zabbix ALL=(root) NOPASSWD: /usr/local/bin/zbx-rpm.sh
CONF
chmod 0440 /etc/sudoers.d/zabbix-rpm
visudo -c
```

Then the fragment, and a restart:

```sh
install -m 0644 agent/rpm-improved.conf /etc/zabbix/zabbix_agent2.d/rpm-improved.conf
systemctl restart zabbix-agent2
```

Confirm from the Zabbix server:

```sh
zabbix_get -s <docker-host> -k rpm.probe          # 1
zabbix_get -s <docker-host> -k rpm.nodes_down     # 0
```

### 4. Import the template

In Zabbix: **Data collection → Templates → Import**, choose
`templates/rpm-improved-by-zabbix-agent.yaml`, then link
*RPM Improved by Zabbix agent* to the host running the agent.

## Thresholds

Macros on the template, so they are changed in Zabbix rather than here.

| Macro | Default | Meaning |
|---|---|---|
| `{$RPM.BACKUP.WARN}` | `172800` | No good backup for two days |
| `{$RPM.BACKUP.HIGH}` | `604800` | No good backup for a week |
| `{$RPM.PENDING.MAX}` | `0` | Staged revisions tolerated, after an hour |
| `{$RPM.LOGINS.MAX}` | `5` | Failed sign-ins in 15 minutes |
| `{$RPM.GEOIP.MAX}` | `120` | Days before the country database is stale |
| `{$RPM.CERT.WARN}` | `14` | Days to certificate expiry, warning |
| `{$RPM.CERT.HIGH}` | `7` | Days to certificate expiry, high |
| `{$RPM.ATTACKS.MAX}` | `60` | Attacks a minute at one site, sustained 5 minutes |

## If something reports -1

That is the collector saying it could not read a value, and the template alarms
on it. In order of likelihood: the role is missing a grant after an upgrade; the
container name is wrong; the sudoers rule does not match the path; the query
timed out because the database is loaded. Run the collector by hand as `zabbix`
to see which.

```sh
sudo -u zabbix /usr/bin/sudo /usr/local/bin/zbx-rpm.sh nodes_down
```
