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

## The decoder contract

Because an unmatched event vanishes silently, here is exactly what we
emit, so the decoder can be written against it rather than guessed at.

Every event carries `product: "rpm-improved"` and an `event` field that
is `attack`, `audit` or `test`.

**`event: "attack"`**

| Field | Type | Notes |
|---|---|---|
| `at` | string | RFC 3339, UTC |
| `host` | string | the site that was hit; a bare IP means it was aimed at the address |
| `source_ip` | string | the visitor |
| `action` | string | `Prevent` (refused) or `Detect` (recorded, allowed through) |
| `attack_type` | string | `SQL Injection`, `Path Traversal`, `General`, … |
| `severity` | string | `Low` `Medium` `High` `Critical` |
| `confidence` | string | same scale |
| `threat_level` | integer | 0–10 |
| `method`, `uri` | string | the request |
| `event_id` | string | UUID, matches the incident id on the refusal page |
| `matched`, `rule`, `practice` | string | what fired |

**`event: "audit"`**

| Field | Type | Notes |
|---|---|---|
| `at` | string | RFC 3339, UTC |
| `actor` | string | an operator's address, or `token:<name>` |
| `actor_kind` | string | `user` or `token` |
| `action` | string | `settings.save`, `host.update`, `apply`, … |
| `object_type`, `object_id` | string, integer | what was changed |
| `detail` | string | free text, often empty |

**`event: "test"`** carries `detail` and nothing else. It is what the
panel's Test button sends.

## The rules

`rules/` holds ten Sigma rules. Each has a UUID, a **string** level,
and keeps its old 4.x number as a tag (`rpm.legacy_rule_id.110021`) so
both sides can still grep for it.

| Was | Level | Fires on |
|---|---|---|
| 110001 | medium | an attack was recorded |
| 110002 | low | an attack was refused — the WAF working |
| 110003 | **high** | an attack detected but **not** blocked |
| 110004 | **critical** | a critical attack |
| 110006 | medium | aimed at the bare address, not a configured site |
| 110020 | low | an administrator did something |
| 110021 | **high** | **an administrator weakened protection** |
| 110022 | medium | installation settings changed |
| 110023 | low | a configuration was applied |
| 110090 | low | forwarding test received |

They are marked `status: experimental` because we cannot validate them
against a 5.0 manager ourselves. Please run them through Content
Manager and tell us what needs changing — we will fix them here.

### 110021 is an audit event, and this matters

It is the rule we would route somewhere people look: it fires when a
WAF profile is set to detect-only or an exception is added, which is
the first thing an intruder does after reaching the admin panel.

It arrives on the **audit** feed, not the attack feed. Taking "attacks
only" removes it. Our own integration guide used to invite exactly that
mistake; the setting is now labelled for what it costs to switch off
rather than for what it contains.

### 110005 has no equivalent here

"20 attacks from one source in a minute" was a 4.x `frequency` /
`timeframe` rule. Sigma in 5.0 has no direct equivalent, and the
documented route is an indexer **Alerting monitor** rather than a rule.
We have not shipped one, because the index name and mapping are yours
rather than ours. The shape is a count aggregation over a one-minute
window, grouped by `source_ip`, filtered to `product: rpm-improved` and
`event: attack`.

Tell us your index name and we will write it.

## Validating it

In this order, because each step proves the one before:

1. Press **Test** in RPM. It should report the line was written.
2. `tail -1` the file on the proxy host — the event should be there.
3. Confirm the agent is connected on the manager.
4. **Query the indexer for `product: "rpm-improved"`.** This is the
   only step that proves anything: steps 1–3 can all pass while the
   event is discarded for want of a decoder.

If step 4 is empty while 1–3 pass, the decoder is the thing to look at,
and nothing will be logged to tell you so.
