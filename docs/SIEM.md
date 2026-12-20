# Forwarding to a SIEM

A copy of every attack, and optionally every configuration change,
written to a file a collector agent reads. The record stays here; this
is a copy, and nothing waits on it.

Configured under **Settings → SIEM and XDR forwarding**, which also
shows what the local agent is doing with the file: connected, reading,
how many lines, how many dropped.

> **The syslog transport was removed on 20 December 2026**, along with
> Wazuh 4.x support.
>
> Wazuh 5.0 removed its syslog receiver outright, so the transport
> reached nothing on a current manager. UDP syslog also loses events
> without saying so, and the first thing it loses under load is a burst
> — which is an attack.
>
> Nothing is lost by the removal: the file is one JSON object per line,
> which Filebeat, Fluent Bit, Vector, Splunk's forwarder and rsyslog's
> `imfile` all read as happily as a Wazuh agent does. The file was
> always the better transport; it is now the only one.

## What it sends

One JSON object per line, no framing. The syslog header this file used
to describe went when the syslog transport did.

```json
{"event":"attack","action":"Prevent","host":"example.net",
 "source_ip":"203.0.113.9","attack_type":"SQL Injection",
 "severity":"Critical","uri":"/search?q=...","event_id":"...",
 "node":"edge-1","node_id":3,"product":"rpm-improved"}
```

`event` says which kind it is. A collector that selects on it can give
each kind its own rules and its own thresholds, which matters more than
it sounds: three of these would raise false alarms on the others' rules.

| `event` | What it is | Why it is separate |
|---|---|---|
| `attack` | what the internet tried, and whether it was refused | — |
| `audit` | who changed what, and when | the reason to send this anywhere at all |
| `panel` | an administrator using this product's own API | 85% of a measured feed, and it is **not** all low severity |
| `probe` | a node answering that it is alive | matched "attack NOT blocked" at high severity, on every one |
| `test` | the button on the Settings screen | so a pipeline can be proven end to end |

**`panel` is the one to read about before writing a rule.** The control
plane is published through this proxy like any other site, so the engine
inspects an administrator's own session. Ordinary administration reaches
High severity — saving an exception whose comment contains an apostrophe
is rated Remote Code Execution and SQL Injection against the person who
typed it. There is no way to stop that at the source: an open-appsec
exception takes `accept` or `drop`, and `accept` stops the blocking, not
the inspection or the logging. Thresholding that dataset on severity
produces false alarms; see
[`integrations/wazuh/README.md`](../integrations/wazuh/README.md).

### Frontend attribution

`node` and `node_id` say **which frontend saw the event**. One control
plane can serve several nginx nodes, and the control plane is the only
thing that writes this file — so without them a collector sees one agent
and a row of indistinguishable sources. `host` is the site that was
attacked, not the proxy that saw it.

On an `audit` event they name the frontend the administrator's session
came **through**, which is a different question and the one worth
answering once a fleet has several.

## Transport

A file, and nothing else. RPM appends to it; an agent reads it.

There is no network listener, no port to choose and no packet to lose,
which removes the failure this section used to spend most of its length
warning about. It also removes the question of what to point at a Wazuh
manager: nothing here speaks to one.

## Wazuh

The decoder and Sigma rules are in
[`integrations/wazuh/`](../integrations/wazuh/); installing and
enrolling the agent is [WAZUH-ONBOARDING.md](WAZUH-ONBOARDING.md).

In short: RPM writes a file, a Wazuh agent on the control-plane host
reads it, and that agent talks to the manager. RPM never speaks to a
Wazuh manager itself, which is why no manager address appears anywhere
in this product.

## Installing and enrolling the agent

Step by step, with the permissions and enrolment questions answered by
measurement rather than inference: **[WAZUH-ONBOARDING.md](WAZUH-ONBOARDING.md)**.

## When the manager is on another host

Everything above assumes the Wazuh agent reads the feed file beside the
product. Split them and the feed has to cross a network, which changes
what you are trusting.

### Not 514, and NOT 1514

Port 514 is privileged: something must run as root to bind it, and on a
Wazuh manager that something is usually not the manager.

**1514 is wrong too**, for the reason given above: it is the agent
protocol, authenticated, and this feed does not speak it. An earlier
draft of this section said to use 1514 and contradicted the paragraph
two screens up. Pick a port that is not 1514, 1515 or 1516 — Wazuh's
agent, enrolment and cluster ports — and give it to a syslog remote:

```xml
<remote>
  <connection>syslog</connection>
  <port>1517</port>
  <protocol>tcp</protocol>
  <allowed-ips>10.0.0.0/8</allowed-ips>
</remote>
```

A manager listening on a port outside 1514–1516 is almost always a
syslog remote somebody configured on purpose. If you find one open
between your hosts and nothing explains it, that is the likely answer,
and it is the path that needs no agent and no root on the sending
side.

**TCP, not UDP.** UDP syslog drops silently under load, and the thing it
drops first is a burst — which is exactly an attack. A feed that loses
events when events matter most is worse than no feed, because the empty
dashboard looks like quiet.

### Publishing the port does not mean what you think

Docker publishes a port by writing DNAT rules that are evaluated
**before** your firewall's INPUT chain. `ports: ["1514:1514"]` is open to
the entire internet whatever `ufw status` says, and ufw will report the
port as closed while it is serving.

Bind it to one address:

```yaml
ports:
  - "10.0.0.5:1514:1514"   # the private interface, not 0.0.0.0
```

### What syslog does not give you

Syslog has no authentication and no encryption. Anyone who can reach
that port can write events that arrive looking exactly like this
product's, which means they can fabricate an attack, or — worse — a
quiet period. `allowed-ips` filters on a source address that is itself
unauthenticated.

So the link between a split deployment and its manager belongs on a
private network or a VPN, not on anything routable. If it has to cross
untrusted ground, put it in a tunnel and point both ends at the tunnel's
addresses.

Nothing in this product checks that you did. It writes the feed; what
carries it is yours.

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
