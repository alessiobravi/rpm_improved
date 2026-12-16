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

## Transport: an agent on the proxy host

RPM writes events to a file; a Wazuh agent on the same host reads it
and ships them over mutual TLS. This is the only path a 5.0 manager
accepts, and it is better than the syslog design it replaces: nothing
on the wire can forge an event into your SIEM, no inbound port is
opened at either end, and a stalled feed shows up as a disconnected
agent instead of as silence.

**On the RPM side** — Settings → SIEM and XDR forwarding:

```
Also write events to a file:  /var/log/rpm/events.json
```

Press **Test**. It writes one line and tells you so, or says why it
could not. By default that path is the `rpm_events` Docker volume,
which on the host is:

```
/var/lib/docker/volumes/rpm_events/_data/events.json
```

To put it somewhere more ordinary on the host, replace the volume with
a bind mount in `compose.yaml` — the path *inside* the container stays
`/var/log/rpm`:

```yaml
    volumes:
      - /var/log/rpm-improved:/var/log/rpm
```

The setting only accepts a filename directly under `/var/log/rpm`.
An operator setting that became an arbitrary file write would be a
privilege escalation for anyone who reached the panel, so the root is
fixed and the volume is what decides where it lands on the host.

The file is one JSON object per line with **no syslog header**, rolled
over at 64 MB keeping one previous generation.

**On the agent side** — `/var/ossec/etc/ossec.conf` on the proxy host:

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
| `product` | `event.module` = `rpm-improved` | the selector every rule matches on |
| — | `event.dataset` | `rpm-improved.waf` / `.audit` / `.test` |
| `at` | `@timestamp` | |
| `source_ip` | `source.ip` | |
| `host` | `url.domain` | a bare IP means it was aimed at the address |
| `uri` | `url.path` | |
| `method` | `http.request.method` | |
| `event_id` | `event.id` | matches the incident id on the refusal page |
| `action` | `event.action` + `event.outcome` | `blocked`/`detected` |
| `severity` | `event.severity` | **mapped, not cast**: Low 3, Medium 5, High 7, Critical 9 |
| `severity` | `log.level` | the original word, kept readable |
| `threat_level` | `event.risk_score` | 0–10 |
| `attack_type` | `rule.category` | |
| `rule` | `rule.name` | |
| `practice` | `rule.ruleset` | |
| `matched` | `rule.description` | |
| `confidence` | `threat.indicator.confidence` | |
| `actor` | `user.name` | audit only |
| `actor_kind` | `event.provider` | `user` or `token` |

`event.severity` being typed `long` is why severity is mapped rather
than cast. A cast would silently produce `0` and every attack would
look equally unimportant.

**Three we are unsure of**, and would rather ask than guess:

- `log.level` and `threat.indicator.confidence` — standard ECS, but
  only your allow-list says whether they are among the 2315 permitted
  paths. If either is not, tell us and we will drop it; nothing
  depends on them.
- `object_type` and `object_id` on audit events have **no** clean WCS
  home and are currently dropped. They say *which* host or profile was
  changed. Options as we see them: fold them into `event.reason` as
  text, or extend the template. Your call — we did not want to invent
  a field that gets the document rejected.

Validate with `wazuh-logtest` before promoting. We cannot run a 5.0
manager here, so treat the paths above as proposed-and-checkable.
Anything logtest rejects, tell us and we will change it at our end
rather than leave you patching locally.

## The rules

`rules/` holds nine Sigma rules. Each has a UUID, a **string** level,
matches dotted WCS paths, and keeps its old 4.x number as a tag
(`rpm.legacy_rule_id.110021`) so both sides can still grep for it.

| Was | Level | Fires on |
|---|---|---|
| 110002 | low | an attack was refused — the WAF working |
| 110003 | **high** | an attack detected but **not** blocked |
| 110004 | **critical** | a critical attack |
| 110006 | medium | aimed at the bare address, not a configured site |
| 110020 | low | an administrator did something |
| 110021 | **high** | **an administrator weakened protection** |
| 110022 | medium | installation settings changed |
| 110023 | low | a configuration was applied |
| 110090 | low | forwarding test received |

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
attack, an administrator action and the forwarding test — taken from a
running installation rather than written by hand, so it is exactly
what the agent will deliver.

That inverts the obvious order: the enrolment has to come first,
because nothing else can be checked without it.

1. Enrol the agent on the proxy host and confirm it is connected.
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
