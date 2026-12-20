# Onboarding a Wazuh 5.0 agent

A runbook. Every command was run on a real host — Debian 13, Wazuh
agent 5.0.0-1 — and the output quoted is what it printed.

**Wazuh 4.x is not supported.** 5.0 removed the syslog receiver and
replaced the XML ruleset with Sigma content in the indexer, so the 4.x
material reached nothing and was removed on 20 December 2026. If your
manager is 4.x, this product's feed cannot reach it.

## What you need

One thing: **an enrolment token**, from whoever runs the manager.

The token carries the manager's address and its trust anchor, so there
is no address to type, no CA to copy, and no port to choose. You can do
everything up to enrolment without it.

## 1. Install the agent

```sh
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH \
  | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/production/5.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list

apt-get update
apt-get install -y wazuh-agent
```

> **The 5.x path needs `production/`.** `packages.wazuh.com/5.x/apt/`
> returns **403**, which reads exactly like an unreleased version —
> `4.x/apt/` has no prefix, so reaching for `5.x/apt/` by analogy is the
> natural move and it is wrong. The correct path is
> `production/5.x/apt/`.

Only **outbound 443 to packages.wazuh.com** is needed here. This works
on a host whose agent ports are entirely blocked.

**`WAZUH_MANAGER` does nothing on 5.0.** The installer says so:

```
WAZUH_MANAGER is not supported in 5.0 and was ignored: registration is
configured by WAZUH_ENROLLMENT_TOKEN alone
```

Any guide that sets it is a 4.x guide.

## 2. Point it at the feed

RPM writes one JSON object per line. `json` format means the decoder
receives every field with no field list to maintain.

Inside `<ossec_config>` in `/var/ossec/etc/ossec.conf`:

```xml
  <localfile>
    <log_format>json</log_format>
    <location>/var/lib/docker/volumes/rpm_events/_data/events.json</location>
  </localfile>
```

That path is the `rpm_events` Docker volume and is the same on every
stock installation: `deploy/compose.yaml` pins `name: rpm`, so the
volume prefix does not depend on where you cloned.

A fresh 5.0 config has **no `<server>` block**. Enrolment writes it.
Nothing is missing.

### Permissions, answered by measurement

```
-rw-r----- 1 10001 root 14988549 events.json
```

Owner is the container's uid `10001`, which has no account on the host.
The group is **`root`** — not `65533`, which earlier versions of our own
documentation claimed. On a stock install:

```
root     wazuh-logcollector     <- reads the file
root     wazuh-modulesd
root     wazuh-syscheckd
wazuh    wazuh-agentd           <- ships it; never opens the file
```

`wazuh-logcollector` runs as **root** and reads it with nothing added —
no ACL, no group change, no mode widening. The agent says so itself:

```
wazuh-logcollector: INFO: (1950): Analyzing file:
  '/var/lib/docker/volumes/rpm_events/_data/events.json'.
```

To check which user yours runs as — note **`-f`**, not `-x`:

```sh
ps -o user= -p "$(pgrep -f wazuh-logcollector | head -1)"
```

`pgrep -x` cannot work here: the kernel truncates `comm` at 15
characters and `wazuh-logcollector` is 18, so `-x` returns nothing on
every host, always, and reads as "the process is not running".

## 3. Enrol

Get the token from your Wazuh administrator, put it in a file, and:

```sh
systemctl stop wazuh-agent                      # it refuses while agentd runs
/var/ossec/bin/wazuh-agent-auth --token-file /root/token
systemctl enable --now wazuh-agent              # identity is loaded at startup
```

The token is read from a file or standard input and **never from the
command line**, so it stays out of the process list and your shell
history.

Useful before committing to anything:

```sh
/var/ossec/bin/wazuh-agent-auth --show-token < /root/token   # decode, writes nothing
/var/ossec/bin/wazuh-agent-auth --token-file /root/token -n  # dry run, contacts nothing
```

Other flags: `--force-enroll` to re-register an agent that already has a
key, which mints a **new id**; `--certs-only` to follow a manager that
rotated its CA or changed address, leaving the registration alone.

Exit codes are specific, and worth reading rather than just checking for
zero:

| | |
|---|---|
| 0 | done |
| 1 | could not run |
| 2 | token rejected |
| 3 | CA not established |
| 4 | enrolment refused |
| 5 | not committed |
| 6 | config not updated |

### Which port

5.0 moved agent communication to an HTTPS service. In a deployment where
`1514` and `1515` were blocked and `1517` was open, `1517` answered
HTTPS with JSON:

```
$ curl -k -i https://<manager>:1517/
HTTP/1.1 404 Not Found
Content-Type: application/json
{"error":"not_found"}
```

The token names the address and port, so there is usually nothing to
choose. If enrolment fails, check what the token points at before asking
anyone to open 1514 or 1515 — those are the 4.x ports.

## 4. Verify the artefact, not the exit code

```sh
# every daemon up
/var/ossec/bin/wazuh-control status

# the feed is being read
grep events.json /var/ossec/logs/ossec.log

# connected, not merely running
grep -E "Connected to the server|Unable to connect" /var/ossec/logs/ossec.log | tail -3
```

Working looks like **both** of these:

```
wazuh-logcollector: INFO: (1950): Analyzing file: '.../events.json'.
wazuh-agentd: INFO: Connected to the server ...
```

Then, on the manager side, the agent shows **Active** — and finally:

> **Retrieve one named event from the indexer, by id.**

Nothing short of that proves the path. An event that reaches a 5.0
manager and matches no decoder is discarded **silently**: the agent is
green, the manager is green, and the event is gone. This is the failure
this integration keeps producing, so it is the only acceptance test
worth running.

## Do the frontends need agents?

**Not for this feed.** Every proxy ships what open-appsec saw to the
control plane, and the control plane is the only component that writes
the event file. Nine frontends still need exactly **one** Wazuh agent
for RPM, on the host running `rpm-core`. An agent enrolled on a frontend
finds no file there and reports nothing, while the frontend itself looks
perfectly healthy.

**That is a statement about this feed, not about those machines.** A
Wazuh agent watches a host: file integrity, SCA, rootcheck, SSH, the
system's own logs. Frontends are hosts, usually internet-facing ones,
and most operators do want agents on them for exactly those reasons.
Enrol them like any other server — just do not expect RPM's attack feed
to arrive twice because you did.

## Content

The decoder and Sigma rules are in
[`integrations/wazuh/`](../integrations/wazuh/).

Rule ids are regenerable — see
[`scripts/sigma-rule-id.py`](../scripts/sigma-rule-id.py):

```
NAMESPACE = uuid5(URL, "https://github.com/alessiobravi/rpm_improved")
rule id   = uuid5(NAMESPACE, "<legacy numeric id>")
```

Given `110021`, anybody arrives at the same uuid, with no table to share.

## Is a field allowed? Ask the index, do not guess

Wazuh 5.0's event index is `strict_allow_templates`: a document carrying
a path that is not allow-listed is **rejected**, not merely unmatched.
The allow-list is around 2,315 dynamic templates, 51 of them under
`observer.*`.

This matters because the failure is silent from our side. A decoder that
writes an unlisted path produces no document and no error anybody
downstream of it will see, which is the same shape as a decoder that
never ran.

Any manager can answer "is this field allowed" in one query, so there is
no need to load content and watch what happens:

```sh
cd /etc/wazuh-indexer/certs
curl -sS -k --cert admin.pem --key admin-key.pem \
  'https://127.0.0.1:9200/.ds-wazuh-events-v5-security-000001/_mapping' \
| python3 -c 'import sys,json; m=json.load(sys.stdin); m=m[list(m)[0]]["mappings"];
print(sorted(p for t in m["dynamic_templates"] for b in t.values()
      if isinstance(p:=b.get("path_match",""),str) and p.startswith("observer")))'
```

Change the `startswith` prefix for other namespaces. Ask before writing a
mapping, not after a week of empty queries: the fields this integration
uses were confirmed this way, and the one defect that cost the most --
a decoder whose parent resolved to nothing -- was exactly this class of
mistake, made because a resource was assumed to exist.

## Several frontends, one control plane

Every nginx node ships what open-appsec saw to the control plane, and
the control plane is the only component that writes the event file. So:

- **One agent, on the control plane.** Nine frontends do not need nine
  agents for RPM's events; the frontends write no event file.
- **`agent.name` is the control plane**, and that is correct. It is what
  shipped the event.
- **`observer.name` is the frontend**, as RPM names it, with
  `observer.type: proxy` and the node id in `observer.serial_number`.

Split, filter and aggregate per frontend on `observer.name`. The shipped
rules do not reference it and keep working unchanged; per-frontend
alerting is a rule you add, not a change to ours.

Whether the frontends should run agents *for their own sake* is a
separate question with a different answer. They are hosts, and an agent
watches hosts — file integrity, vulnerabilities, logins. That is worth
having, and it has nothing to do with this feed.

## A rejected decoder stops the feed

Not just the change. The feed.

On 20 December a decoder of ours failed to parse, because a cast was
nested inside `concat()`. The engine refused the new version and kept
the previous one, which sounds like a safe fallback and is not:

```
18:16:10Z   last event ingested
            ... 36 minutes, nothing ...
18:52:11Z   first event after the fix was deployed
```

The longest natural gap in the preceding 24 hours was three minutes.
Events written during that window were not queued and did not arrive
late: the indexed timestamp tracks the event's own `at` field, so a
replayed event would have appeared in the gap. Nothing did. They are
gone.

So the cost of a malformed decoder is not a missing field and not a
deploy that does nothing. It is **every event, for as long as it is
deployed**, with the manager reporting the previous version as live.

Two things follow:

1. **Never deploy decoder content without checking it parsed.** The
   manager's own log says so; nothing downstream does.
2. **Watch for feed silence, not for a heartbeat.** A dead-man switch on
   the events themselves catches this. One on a heartbeat does not,
   because the heartbeat is an event too and dies with the rest.

## Turning on certificate verification

The agent ships with no `<ssl>` block and the compiled default is **no
verification**, so an agent that connects proves nothing about who it
connected to. Verification is one element and one file.

```xml
<agent>
  <manager>
    <endpoint><manager-address></endpoint>
  </manager>
  <ssl>
    <certificate_authorities>/var/ossec/etc/certs/root-ca.pem</certificate_authorities>
    <verification_mode>full</verification_mode>
  </ssl>
</agent>
```

**`<certificate_authorities>` takes the path directly.** A `<ca>` child
inside it parses without complaint and yields an empty path, and the
agent then refuses to start with `(4118) <verification_mode> is not
'none' but <certificate_authorities> is missing or unreadable: ''` --
naming the element it did read and not the child it ignored.

`full` works where the manager's certificate carries the address you
connect to in its SAN. Check before trusting it:

```
openssl s_client -connect <manager>:1517 -showcerts </dev/null 2>/dev/null \
  | openssl x509 -noout -ext subjectAltName
```

If you connect by IP and only `DNS:` entries are listed, `full` will
lock the agent out; use `certificate` instead, or connect by name.

### Verify the anchor, then verify the verification

Take the root from the chain the manager serves and check its
fingerprint against one the manager's operators published **by some
other route**:

```
openssl x509 -in root-ca.pem -noout -fingerprint -sha256
```

An anchor received over a channel you have not yet authenticated is
worth exactly what that channel is worth.

Then prove the check actually runs, because a connected agent looks
identical whether verification is on or off:

```
# point it at a self-signed certificate that is NOT the manager's
openssl req -x509 -newkey rsa:2048 -keyout /tmp/b.key -out /tmp/b.pem \
  -days 1 -nodes -subj "/CN=not-the-manager"
```

With a wrong anchor the agent must sit at `status='pending'` and log
`Could not verify the manager's certificate`. If it reaches
`'connected'`, verification is not on, whatever the configuration says.
Put the real anchor back afterwards.

File at `/var/ossec/etc/certs/root-ca.pem`, `root:wazuh`, `0640`.
