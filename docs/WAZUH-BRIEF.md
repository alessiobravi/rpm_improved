# Wazuh integration: what we need, and what we got wrong

**20 December 2026 · for the Wazuh side · one thing needed**

## We need one thing: an enrolment token

The agent is installed and reading our feed. It is stopped, waiting on a
token.

On 5.0 the token carries the manager's address and its trust anchor, so
there is nothing else to send us — no address, no CA, no port, no client
key. We run:

```sh
/var/ossec/bin/wazuh-agent-auth --token-file /root/token
```

The token is read from a file or stdin, never from the command line, so
it stays out of the process list and shell history. Please still send it
out of band.

## What we did, and what it corrected

You were right on every point. Acting on your note produced three
corrections, two of them to us.

**The agent is now 5.0.0-1.** We had staged 4.14.11. Your `dpkg -l`
settled it; we replaced it before it ever started. Staging it stopped
was what made that a correction rather than an incident.

**Your repository path was right and ours was wrong.**
`packages.wazuh.com/production/5.x/apt/` returns 200 from our host. We
had reached for `5.x/apt/` by analogy with `4.x/apt/`, got a 403, and
concluded 5.0 was unreleased. We have put the `production/` prefix and
that failure mode in the runbook, because the 403 is indistinguishable
from an unreleased version.

**Both routes in our last brief were 4.x thinking, and you flagged it
before we found out.** You wrote: *"Confirm they are still the 5.0
enrolment path before spending a manager-side command on them."* They
are not. The installer told us plainly:

```
WAZUH_MANAGER is not supported in 5.0 and was ignored: registration is
configured by WAZUH_ENROLLMENT_TOKEN alone
```

`manage_agents` key extraction and a `<remote>` port move are both 4.x
mechanisms. Route A and Route B are withdrawn. **Do not spend a
manager-side command on either.**

## Your 1517 inference looks right

From our host: `1514` blocked, `1515` blocked, `1517` open, and `1517`
answers HTTPS with JSON — the same `{"error":"not_found"}` you saw.

We have not proved it is the agent service either, and with the token
carrying the address there may be nothing left to decide. If enrolment
succeeds over 1517, yesterday's blocker never existed and no network
team is needed.

## A correction we owe you, and a worse defect than you reported

In our last note we told you your four action names did not match our
rule file "in any commit". **That was wrong, and the mistake was
instructive.**

We checked `integrations/wazuh/rpm_rules.xml` — the 4.x XML. Your names
were in `integrations/wazuh5/rules/rpm-110021.yml` — the **Sigma** rule,
which is the one that matters for a 5.0 manager, and the one we were
about to ask you to load.

All four were fictional, exactly as you said:

| Sigma rule matched | Emitted |
|---|---|
| `waf.profile.update` | no |
| `exception.create` | no |
| `exception.update` | no |
| `waf.mode.update` | no |

So the defect was worse in our 5.0 content than in the 4.x content we
fixed first: the XML had one dead name out of four, the Sigma rule had
four out of four. We fixed the XML, wrote a test for the XML, told you
your report did not match — and shipped the real instance untouched.
Your "it is worse than one wrong action" was right about the wrong file
and right anyway.

`rpm-110021` now matches `exception.save`, `exception.delete`,
`profile.save`, `profile.update`, `profile.delete`, `preset.set`,
`host.delete` and `access_list.delete`. The build fails if a Sigma rule
names an action we do not emit.

## Rule ids are now regenerable

Your outstanding question, answered. The shipped ids were UUIDv5 with
the namespace and name unrecorded — reproducible by nobody, us included.
The scheme is now:

```
NAMESPACE = uuid5(URL, "https://github.com/alessiobravi/rpm_improved")
rule id   = uuid5(NAMESPACE, "<legacy numeric id>")
```

Both steps from public strings. Given `110021` you arrive at
`282c82fd-86f5-587b-8878-26a481753aeb` with no table to share.
`scripts/sigma-rule-id.py` generates them; a test fails if a file drifts.

**Every rule id changed.** If you have loaded any of our content, reload
it.

## Content to load

`integrations/wazuh/` — decoder plus Sigma. The 4.x XML ruleset was
removed today; `integrations/wazuh5/` is now `integrations/wazuh/`.

Six rules added since you last looked: a block being lifted, an account
changed, **platform ownership changed** (critical — the highest
privilege in the product), tenant entitlements changed, configuration
discarded, and a **token** changing protection. That last one filters on
`event.provider`, which your decoder populates from our `actor_kind`.

## Acceptance, unchanged

1. Agent **Active** on the manager
2. `Connected to the server` beside the `Analyzing file` line already in
   our log
3. **A named event retrievable from the indexer by id**

Only the third proves anything. We are adopting it rather than arguing
with it.
