# Forwarding to a SIEM

A copy of every attack, and optionally every configuration change, sent
as syslog to a collector you already run. The record stays here; this is
a copy, and nothing waits on it.

Configured under **Settings → SIEM and XDR forwarding**. There is no
environment variable: a global switch that only exists in a file on the
host is one the panel cannot show you.

## What it sends

One line per event. An RFC3164 header, the program tag `rpm-improved`,
then the event as JSON:

```
<134>2026-12-15T10:28:58Z rpm-improved: {"event":"attack","action":"Prevent",
 "host":"example.net","source_ip":"203.0.113.9","attack_type":"SQL Injection",
 "severity":"Critical","uri":"/search?q=...","event_id":"...","product":"rpm-improved"}
```

Two feeds, switched separately:

| Feed | What it answers |
|---|---|
| **Attacks** | what the internet tried, and whether it was refused |
| **Configuration changes** | who changed what, and when |

The second is the one that answers *"who opened that port on Tuesday"*,
and it is the reason to send this anywhere at all rather than reading
the Attacks screen.

## Transport

`514/udp` by default, because that is what a syslog receiver listens on.

**UDP loses events silently.** It cannot tell you the port is closed,
the collector is down, or the packet was dropped under load — the test
button says as much when you use it. TCP reports a refused connection
and is the better choice unless something in between forbids it.

A Wazuh manager's **1514** is for its own agents, which speak an
authenticated protocol. Pointing this at 1514 will not work; use the
manager's syslog input.

## Wazuh

Decoders and rules are in [`integrations/wazuh/`](../integrations/wazuh/).

```sh
cp integrations/wazuh/rpm_decoders.xml /var/ossec/etc/decoders/
cp integrations/wazuh/rpm_rules.xml    /var/ossec/etc/rules/
/var/ossec/bin/wazuh-control restart
```

and give the manager somewhere to receive it:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>10.0.0.0/8</allowed-ips>
</remote>
```

The decoder hands the JSON to Wazuh's own decoder, so every field in the
event becomes a field you can write a rule against — there is no field
list to keep in step with this product.

The rules that ship rank **an attack that was not blocked above one that
was**. A refused attack is the system working; an attack in detect mode
is one nobody stopped, and that is the one worth waking somebody for.

| Rule | Level | What |
|---|---|---|
| 110002 | 4 | refused attack |
| 110003 | 8 | attack **not** blocked |
| 110004 | 10 | critical attack |
| 110005 | 10 | one address, 20 attacks in a minute |
| 110006 | 6 | attack aimed at the address, not a configured site |
| 110021 | 9 | somebody weakened protection |
| 110022 | 7 | installation settings changed |

## What this is not

It does not put a Wazuh agent in these containers. An agent is
host-scoped: it registers with a manager, holds persistent keys, and
checks file integrity against a filesystem. Five containers would mean
five registrations, five lots of state on ephemeral disks, and integrity
checks watching a read-only image. Run one agent on the host, which
works today and needs nothing from this product.

It does not let the SIEM ban anything. RPM already decides bans, with
CrowdSec alongside it, and a third opinion arriving over syslog would
have to be reconciled with both. If you want that, it should be designed
rather than bolted on.
