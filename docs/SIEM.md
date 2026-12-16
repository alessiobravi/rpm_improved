# Forwarding to a SIEM

> **Wazuh 5.0 and later need a different transport.** 5.0 removed the
> syslog receiver outright, and replaced the XML ruleset with Sigma
> content in the indexer, so the syslog setup below reaches nothing and
> the XML decoder has nowhere to load. Worse, 5.0 discards events that
> match no decoder **silently** — a broken integration looks perfectly
> healthy. Use [integrations/wazuh5/](../integrations/wazuh5/), which
> ships an agent-readable file transport and Sigma rules. The rest of
> this page applies to Wazuh 4.x and to any other syslog collector.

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

It does not take orders over syslog. Forwarding is one way out. A SIEM
that wants to act calls the API with a token, which is a different
thing with a different permission — see below.


## Letting the SIEM act

A SIEM correlating across an estate knows things one proxy cannot: an
address probing three hosts is a scan, and the third host never sees the
first two. Two routes let it say so.

```
POST /api/v1/sources/ban     {"value","duration","reason","rule"}
POST /api/v1/sources/allow   {"value","reason"}
```

### The token

Make one in the panel's API tokens with the **`ban`** scope and nothing
else:

```sh
rpm-core token new wazuh --scopes ban
```

That scope can block and clear an address and can do **nothing else** —
not read a host, not read a certificate, not apply a configuration.
Verified: the same token answers `403` on `/hosts`, `/settings` and
`/apply`. Give a system outside this installation the smallest thing
that does the job.

### Precedence

```
global allowlist   outranks everything, including inspection
this               outranks CrowdSec's own decisions
CrowdSec           its own scenarios and shared blocklists
WAF                request content — nothing automated overrides it
```

The last line matters. An **allow here clears source decisions; it does
not stop the request being inspected.** Otherwise anything that could get
an address cleared could deliver an attack unexamined, and a SIEM-driven
allow is automated and broad where the operator's allowlist is
deliberate and narrow.

This applies to proxy frontends, which is where source decisions are
evaluated.

### How it is enforced

Through the CrowdSec local API, not a second mechanism. The proxy
already polls decisions every few seconds and caches them in shared
memory, so a ban placed here takes effect in seconds without a reload,
with a TTL the store understands and a per-origin grouping the panel
already shows. **SIEM bans therefore need CrowdSec enabled.**

Every decision is attributed and expiring:

```
value=203.0.113.77  origin=siem:wazuh  duration=9m54s
scenario=Multiple attacks (wazuh rule 110005)
```

The origin is the token's name, so the panel can group and mute by it
and the Unblock screen can say which rule did this. A reason is
required — an unexplained ban is one nobody can review — and a missing
duration becomes four hours rather than forever, because a ban placed
by an automated thing with no end is how a false positive becomes
permanent.

### Wiring it to Wazuh

[`integrations/wazuh/rpm-ban.sh`](../integrations/wazuh/rpm-ban.sh) is
the active-response script. Wazuh calls it with `add` when a rule fires
and `delete` when the timeout expires, so the ban lifts by itself.

```xml
<active-response>
  <command>rpm-ban</command>
  <location>local</location>
  <rules_id>110004,110005</rules_id>
  <timeout>14400</timeout>
</active-response>
```

110004 is a critical attack; 110005 is one address attacking twenty
times in a minute. Both are decisions a correlator can make and a single
proxy cannot.
