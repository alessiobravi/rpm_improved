# RPM Improved → Wazuh 5.0

For Wazuh **5.0 and later**. If you run 4.x, use `../wazuh/` instead —
the XML decoder and rules there work and this content does not apply.

## What changed, and why this directory exists

Wazuh 5.0 removed the syslog receiver. Not deprecated: removed. Its
configuration schema contains no occurrence of the word, the `remote`
section accepts only agent transports, and the daemon carries no syslog
code. An installation pointing a 5.0 manager at port 514 is talking to
nothing.

5.0 also replaced the XML ruleset with Sigma-format content held in the
indexer, so `rpm_decoders.xml` and `rpm_rules.xml` have nowhere to go,
and there is no numeric rule-ID namespace to reserve 110000–110090 in.

**The part that should worry everyone:** on 5.0, an event that matches
no decoder is discarded with no error, no warning and no dead-letter
queue. Collection and transport succeed and the event simply ceases to
exist. A completely broken integration produces a perfectly healthy
looking pipeline, so **only a positive assertion proves anything** —
a specific event arriving and being queryable. "No errors in the log"
is not evidence here.

Our thanks to the Wazuh operator who tested this rather than assuming
it, and told us.

## Transport: an agent on the control-plane host

> Installing and enrolling that agent, as a runbook:
> **[docs/WAZUH-ONBOARDING.md](../../docs/WAZUH-ONBOARDING.md)**.


RPM writes events to a file; a Wazuh agent on the same host reads it
and ships them over mutual TLS. This is the only path a 5.0 manager
accepts, and it is better than the syslog design it replaces: nothing
on the wire can forge an event into your SIEM, no inbound port is
opened at either end, and a stalled feed shows up as a disconnected
agent instead of as silence.

**One agent, on the host that runs `rpm-core`.** Not on each frontend.
Every proxy's open-appsec agent ships what it sees to the control
plane on 1514, and the control plane is the only component that writes
the event file -- node agents never write one. So a deployment with
one frontend or with nine needs exactly one Wazuh agent, and it goes
where `rpm-core` runs.

This matters when the control plane and the proxies are on different
hosts, which is the normal shape once you have more than one frontend.
An agent enrolled on a frontend finds no file there and reports
nothing, and nothing on either side says why: the frontend is working,
the feed is being written, and the agent is tailing a path that will
never exist. Until 0.8.3 this document said "an agent on the proxy
host", which is true only when the two share a machine -- as they do
on the lab it was written from.

**On the host rather than in a container**, because a Wazuh agent is a
host agent: file integrity, SCA, rootcheck and the system's own logs
are all about the machine, and in a sidecar they watch a container
nobody is interested in while the agent re-registers every time it is
recreated. A sidecar sharing the volume still works where you cannot
install on the host — an immutable image, a host somebody else
manages, Kubernetes — and for shipping this file alone it costs only
those modules. We have not tested that arrangement; if you run it,
we would like to know what it needed.

**On the RPM side** — Settings → SIEM and XDR forwarding:

```
Write events to a file:  /var/log/rpm/events.json
```

Press **Test**. It writes one line and tells you so, or says why it
could not. By default that path is the `rpm_events` Docker volume,
which on the host is:

```
/var/lib/docker/volumes/rpm_events/_data/events.json
```

That name is not an accident of where you cloned. `deploy/compose.yaml`
pins `name: rpm`, so the project name — and therefore the volume
prefix — is the same on every installation regardless of the
directory. The path above is correct for a stock deployment and does
not need checking per host.

**The file is mode `0640`, and in practice that means root.** Checked
on a running host rather than reasoned about: the file is owned by uid
`10001`, and the group is **`root`** -- checked again on 20
December on a stock Debian 13 host, where it reads
`-rw-r----- 1 10001 root`. An earlier reading of `65533` is not what
this deployment shows. uid 10001 has no account on the host —
they are the container's, and `getent` finds nothing for either. So
there is no host user who can read it by group membership, and a
non-root read fails.

That is deliberate as far as the mode goes: it is a feed of which
addresses attacked which sites, and nothing else on the host has
business reading it. A logcollector running as root reads it with
nothing further needed. We had written that yours does; that was our
inference from the common case and not something we checked on your
deployment, so take your own answer over this document's. If yours is
confined to the `wazuh` user, you
cannot fix it by adding that user to a named group, because the group
has no name here — add it to gid `65533` numerically, or use the bind
mount below and own the directory however your agent needs. Worth
settling before enrolment rather than after.

To put it somewhere more ordinary on the host, replace the volume with
a bind mount in `compose.yaml` — the path *inside* the container stays
`/var/log/rpm`:

```yaml
    volumes:
      - /var/log/rpm-improved:/var/log/rpm
```

**Decide this before the agent is enrolled, not after.** Swapping the
volume for a bind mount later moves the file on the host while every
other symptom stays healthy: RPM still writes, the panel's **Test**
still reports success, the agent still runs, and the old inode still
exists with nobody appending to it. On 5.0 that is silent at both ends
— which is the failure this integration was rewritten to avoid, and a
poor one to walk into through a `compose.yaml` edit nobody mentioned.
If it has to change, treat it as a coordinated change with whoever
owns the agent.

The setting only accepts a filename directly under `/var/log/rpm`.
An operator setting that became an arbitrary file write would be a
privilege escalation for anyone who reached the panel, so the root is
fixed and the volume is what decides where it lands on the host.

The file is one JSON object per line with **no syslog header**, rolled
over at 64 MB keeping one previous generation.

**On the agent side** — `/var/ossec/etc/ossec.conf` on the host that
runs `rpm-core`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/lib/docker/volumes/rpm_events/_data/events.json</location>
</localfile>
```

## The decoder

`decoder/rpm-improved.yml`. **We wrote it**, because the mapping is a
decision about our schema and leaving it to you was the wrong way
round.

It cannot be a passthrough: on 5.0 the index is a closed allow-list,
so a document carrying our raw field names is rejected outright rather
than merely unmatched. Every field is mapped to a Wazuh Common Schema
path.

| Ours | WCS path | Note |
|---|---|---|
| `product` | `event.module` = `rpm-improved` | what to **query** on; the rules select on `event.dataset` |
| — | `event.dataset` | `rpm-improved.waf` / `.audit` / `.panel` / `.probe` / `.test` |
| `at` | `@timestamp` | |
| `source_ip` | `source.ip` | |
| `host` | `url.domain` | a bare IP means it was aimed at the address |
| `uri` | `url.path` | |
| `method` | `http.request.method` | |
| `event_id` | `event.id` | matches the incident id on the refusal page |
| `action` | `event.action` + `event.outcome` | `blocked`/`detected` |
| `severity` | `event.severity` | **mapped, not cast**: Info 1, Low 3, Medium 5, High 7, Critical 9 |
| `severity` | `log.level` | the original word, kept readable |
| `threat_level` | `event.risk_score` | 0–10 |
| `attack_type` | `rule.category` | |
| `rule` | `rule.name` | |
| `practice` | `rule.ruleset` | |
| `matched` | `rule.description` | |
| `confidence` | `threat.indicator.confidence` | **its own vocabulary**: Low 3, Medium 5, High 7, Very High 9 |
| `actor` | `user.name` | audit only |
| `actor_kind` | `event.provider` | `user` or `api_key` |
| `object_type`, `object_id`, `detail` | `event.reason` | audit only, joined with spaces |

`event.severity` being typed `long` is why severity is mapped rather
than cast. A cast would silently produce `0` and every attack would
look equally unimportant.

**Severity and confidence do not share a vocabulary.** Severity runs
Info / Low / Medium / High / Critical; confidence runs Low / Medium /
High / **Very High** and is never "Critical". Both words come from
open-appsec unchanged — the control plane passes them through — so
this table is a reading of the engine, not a contract we impose.

`log.level` carries the raw severity word on every attack, which makes
an unmapped one visible rather than silent: `log.level` present with
no `event.severity` beside it. If you ever see that pair, send us the
word and we will add the branch. There is no equivalent safety net on
confidence, so that one is worth a glance during the first load.

**Two we are unsure of**, and would rather ask than guess:

- `log.level` and `threat.indicator.confidence` — standard ECS, but
  only your allow-list says whether they are among the 2315 permitted
  paths. If either is not, tell us and we will drop it; nothing
  depends on them.

We cannot run a 5.0 manager here, so treat every path above as
proposed-and-checkable rather than verified. There is no way for us
to check them: 5.0 ships no `wazuh-logtest` and no Content Manager
API, which is why the only validation that proves anything is a query
against the indexer after a real event has gone through. Anything the
pipeline rejects, or silently drops, tell us and we will change it at
our end rather than leave you patching locally.

## The rules

`rules/` holds nine Sigma rules. Each has a UUID, a **string** level,
matches dotted WCS paths, and keeps its old 4.x number as a tag
(`rpm.legacy_rule_id.110021`) so both sides can still grep for it.

Each rule's `detection` block selects on **`event.dataset`**, which is
already namespaced `rpm-improved.*`. `event.module` is what you query
on; it reaches the rules only through `logsource: product:
rpm-improved`, whose field mapping on 5.0 neither of us has verified.
Nothing depends on that mapping being what we think it is.

| Was | Level | Fires on |
|---|---|---|
| 110002 | low | an attack was refused — the WAF working |
| 110003 | **high** | a high or critical attack detected but **not** blocked |
| 110004 | **critical** | a critical attack |
| 110006 | medium | aimed at the bare address, not a configured site |
| 110020 | low | an administrator did something |
| 110021 | **high** | **an administrator weakened protection** |
| 110022 | medium | installation settings changed |
| 110023 | low | a configuration was applied |
| 110090 | low | forwarding test received |

### 110003 now has a severity floor

The same measurement that found the probe problem found a larger one
beside it, and this one is not about our own traffic.

**In detect mode the engine rates ordinary traffic `Medium` and says
so on every single request.** 110003 selected on `event.action:
detected` with no severity floor, so it fired on all of it, at level
high. Measured on the lab over three minutes: 48 medium detections,
about 960 an hour, every one of them one site's own API traffic and
none of them an attack.

The product already draws this line for itself — only high and
critical count towards "was an attack" on the dashboard and the map,
because counting every detection once made the attack map read "25.8%
of all traffic was an attack" on an installation whose real attacks
were 32 events in 15,562 requests. The SIEM feed was not drawing it.

110003 now selects `event.severity: [7, 9]`. A list rather than a
`|gte` modifier: our mapping emits only 1/3/5/7/9, so naming the two
is exact and does not rest on modifier support in 5.0 that neither of
us has verified.

**Reverse this if you disagree** — it is your detection, and an
argument for seeing every unblocked detection is a reasonable one. But
it should be a decision rather than a default, and the default should
not be the one that cries wolf 960 times an hour.

### Our health probe no longer fires 110003

Found while fixing the missing `Info` severity branch, and it is the
reason that branch mattered more than it looked.

The control plane asks each node whether it is alive over a loopback
listener. open-appsec inspects that request like any other and rates
it `Info` with `action: Detect` — so it was leaving here as an
ordinary attack event on the `rpm-improved.waf` dataset. Two rules
matched it:

- **110003**, "attack detected but NOT blocked", level **high** —
  `event.action: detected` with no severity floor.
- **110006**, "aimed at the bare address", level medium — the probe's
  `url.domain` is `127.0.0.1:8081`, which is exactly the bare-IP
  pattern that rule looks for.

Measured, not estimated: **6 probes a minute, 8,640 a day**, each
matching both rules — about **17,000 findings a day**, half of them
high, every one our own plumbing reporting that protection had failed.

That figure does not scale with your installation. The probe is a
single request to one loopback endpoint on the control plane
(`/__rpm/probe` on `127.0.0.1:8081`), not one per site and not one per
node, so a deployment with nine frontends generates the same six a
minute as a deployment with one. An earlier draft of this document
said the figure came from a two-node lab, which was wrong in a way
worth correcting rather than quietly dropping: it invited you to
double it, and there is nothing here to double.

The same shape as 110021 on `host.update`, on the two other rules that
must not be noisy.

These now leave under `event: "probe"` and land on
**`rpm-improved.probe`**, so no attack rule selects them. They are
still delivered, because quietly dropping events is the failure this
integration is written against, and because they are the only signal
that says the inspection path on a node is working at all: an absence
of attacks is ambiguous, an absence of probes is not.

If you want an alert when a node stops probing, that is an indexer
Alerting monitor too, but the inverse of the one described for 110005
below: a count over `event.dataset: rpm-improved.probe` grouped by
`source.ip`, alerting when the count reaches **zero**. At six a minute
a five-minute window is quiet enough not to flap.

**`sample-events.json` was regenerated for this** — line 3 is a probe
in its new shape, so loading the old file would not have exercised
the new branch.

### 110001 is gone

It matched every attack, so it fired alongside 110002, 110003 and
110004 — up to three findings for one request. In 4.x `if_sid` gave
the narrower rules precedence; Sigma has no equivalent, so the fix is
not to write the broad rule at all. 110020 still covers "an
administrator did something", because nothing else overlaps it.

### 110021 no longer matches host.update

Editing a proxy host is routine and was raising a high-severity
"protection was weakened" on every save — noise on precisely the rule
that must not be noisy. It now matches only the actions that genuinely
reduce inspection: a WAF profile changed, its mode changed, or an
exception added.

### 110021 is an audit event, and this matters

It is the rule we would route somewhere people look: it fires when a
WAF profile is set to detect-only or an exception is added, which is
the first thing an intruder does after reaching the admin panel.

It arrives on the **audit** feed, not the attack feed. Taking "attacks
only" removes it. Our own integration guide used to invite exactly
that mistake; the setting is now labelled for what it costs to switch
off rather than for what it contains.

### 110005 has no equivalent here

"20 attacks from one source in a minute" was a 4.x `frequency` /
`timeframe` rule. Sigma in 5.0 has no direct equivalent, and the
documented route is an indexer **Alerting monitor**. The shape is a
count aggregation over a one-minute window, grouped by `source.ip`,
filtered to `event.module: rpm-improved` and
`event.dataset: rpm-improved.waf`.

## Validating it

**There is no `wazuh-logtest` and no Content Manager API in 5.0**, so
static validation is exhausted. The only way to test the decoder is to
load it and push a real event through. `sample-events.json` beside
this file holds one line of every shape — a blocked attack, a detected
attack, a health probe, an administrator action and the forwarding
test — taken from a running installation rather than written by hand,
so it is exactly what the agent will deliver.

Every line in it was captured from the event file of a live two-node
lab after the fixes in this round, not edited by hand to match the
decoder. That matters here more than it usually would: a sample
written to fit the mapping proves the mapping agrees with itself.

**One exception, stated rather than hidden.** On line 5 — the detected
attack — `host`, `rule` and `source_ip` were replaced with
documentation values. The only detected-but-allowed traffic on that
lab was against the panel's own hostname from a real browser, and
neither belongs in a public repository. Every other field on that
line, and every field on the other four, is exactly as captured.

Line 4 is worth a look before you load anything: `severity: Critical`
beside `confidence: "Very High"`. That one line is the whole of
Defect 1 — two different vocabularies, in the same event.

That inverts the obvious order: the enrolment has to come first,
because nothing else can be checked without it.

1. Enrol the agent on the control-plane host and confirm it is
   connected.
2. Load the decoder and the rules.
3. Feed `sample-events.json` through, or press **Test** in RPM.
4. **Query the indexer for `event.module: "rpm-improved"`.**

Step 4 is the only one that proves anything: 1–3 can all pass while
the event is discarded for want of a decoder, and nothing is logged to
say so.

Query `event.module`, not `product` — `product` is not a permitted
path, so a query for it cannot match even when everything works. The
index is `wazuh-events-v5-<category>`, and the category comes from the
decoder, so the first event that lands names the index and proves
delivery in the same step.

## The panel dataset, and why you want a rule on it

`rpm-improved.panel` carries inspection events for the control plane's
own API: an administrator using the panel, inspected by the engine
because the panel is published through this proxy like any other site.

On the lab that was **85% of everything this feed produced** — 25,493 of
29,980 events, mostly one browser polling `/api/v1/presence` and
matching the `priority` header Chrome sends on every request.

Separating it is not a filter and nothing is dropped. Severity is
carried through untouched, for one reason worth stating plainly:

```
routed to .panel   20,405 Info   5,088 Medium
left on .waf        4,299 Critical   78 Medium   44 High   66 Info
```

**Five thousand of them are Medium, not Info.** A severity filter would
have looked reasonable and thrown away the management plane's entire
middle band. So the events arrive whole, labelled as what they are, and
the floor is yours to set.

### Do not threshold this dataset on severity

An earlier version of this file suggested `Medium` and above. That was
measured from a window of ordinary browsing and it is wrong.

Saving a WAF exception whose comment contains an apostrophe is rated
**High, Remote Code Execution and SQL Injection**, against the
administrator who typed it. Verified:

```
severity High (7)   action Detect   matched "comment"
PUT /api/v1/exceptions/2   attack_type: Remote Code Execution, SQL Injection
```

That is the same finding as the Chrome `priority` header one layer in: a
legitimate field whose ordinary contents read as an attack. There it was
a browser header rated Info; here it is free text in an administrative
form rated High. Any severity can appear on this dataset from ordinary
administration, so a severity floor alone will produce false alerts.

**Critical, threshold 1, is the shape that works.** Administration has
never produced a Critical event; the attack dataset produces thousands.

There is no fix available at the source. An open-appsec exception takes
`accept` or `drop` only -- `accept` stops the blocking, not the
inspection or the logging, and the engine offers no way to silence a
finding. We ship an exception for `/api/v1/` and these events are
generated regardless. Routing them to this dataset is the whole of what
can be done about it.

### Why the dataset is still worth a rule

**An attack on the control plane is the
highest-value event this product can report — it is the host that holds
every certificate and every tenant's configuration. Use `Critical` on
`event.dataset: rpm-improved.panel`, for the reason above.

### What is NOT routed here

Only hosts whose upstream is the control plane. A tenant proxying their
own application at `/api/v1/` is untouched and their attacks stay
attacks — verified on the lab by driving the same path against a
non-panel host and confirming it arrived as `rpm-improved.waf`.

That scoping is the whole safety of this dataset. Routing on the path
alone would have reclassified a customer's incident as our own plumbing.
