# Protection

> **A protection change is not instant.** nginx has the new
> configuration the moment an apply returns, and the inspection engine
> reloads its policy on its own schedule — about half a minute later.
> Switching a host to prevent and testing it straight away shows the
> attack going through, which reads as a WAF that does not work. Wait a
> minute, then test. Restarting the proxy does not speed this up; it
> resets the attachment and makes the wait longer.

### When the engine lets something through

open-appsec fails open by design: if a verdict does not arrive in time,
the request is passed. **This installation changes that** — see below —
but the conditions that trigger it are the engine's own, and they are
worth knowing whichever mode you run in, because they are the moments
when inspection is not happening.

| | |
|---|---|
| A verdict is slower than the window | the request passes. `RPM_WAF_FAIL_OPEN_MS`, 500ms here against the attachment's shipped 50ms |
| Five failed inspections in 20 seconds | global fail-open for a minute, then five and ten on repeats — "transparency mode" |
| Agent CPU above 85% | fail-open until it falls back under 60%, sampled every five seconds |

This installation **fails closed**: an inspection that does not finish
refuses the request. open-appsec's own default is to serve it, and
Nginx Proxy Manager's integration keeps that default — a reasonable
choice for a proxy whose job is to stay up, and the wrong one for a
product whose job is to refuse things. A WAF that serves an attack
because it was busy has not failed safe; it has failed quietly, and the
request it let through is the one that mattered.

> **If the inspection agent dies, the node stops serving.** Not with a
> refusal — with nothing at all. nginx workers wait for a verdict that
> is never coming, every site on the node included, and they go on
> waiting after the agent comes back. Measured, not guessed: four
> requests during an agent outage returned no response, and the node
> was still dead a minute after the agent was running again.
>
> Recovery is one command:
>
> ```
> docker compose restart rpm-proxy
> ```
>
> This is the price of `RPM_WAF_FAIL_MODE=closed`, and it is deliberate
> here: a product that exists to refuse attacks should not serve them
> because its engine was busy. If a node-wide outage is the worse
> failure for you, set `RPM_WAF_FAIL_MODE=open` — open-appsec's own
> default — and an agent crash costs inspection instead of uptime.

> **Fail-closed ignores a host's mode.** A host set to detect, which
> you have told not to block anything, is still refused while
> inspection cannot complete: the refusal comes from the attachment
> before any policy is consulted, so the mode never enters into it.
> Seen on this project's own panel, which sits on a detect profile and
> collected five 403s during an apply.
>
> A panel published through the proxy it configures will therefore
> interrupt itself every time you apply. The web interface rides this
> out — a non-JSON 403 or a dead connection on a GET is retried rather
> than reported — but anything else talking to the API over that proxy,
> a script or a monitor, should expect a second or two of refusals
> after each apply.



`RPM_WAF_FAIL_MODE=open` restores the upstream behaviour. Prefer it if
an occasional refused request costs you more than an occasional
unexamined one.

<details>
<summary>Why this is set the way it is</summary>

open-appsec reads the flag from two places, the profile setting first
and the configuration key second, and because the setting is passed in
as the key's default, **the configuration key wins**:

```cpp
getAttachmentConf<bool>(true,                              // default
                        "agent.failOpenState.nginxModule", // profile setting
                        "HTTP manager", "Fail Open Mode state")
```

The documented route — the *Behavior Upon Failure* page — writes the
profile setting, and reaching it means tying the install to their
central management. The local policy file cannot carry the setting
either: the local generator emits one hardcoded `agent.test.policy`
entry and nothing else. For a self-managed install the configuration
key is the only route, and the stronger of the two.

One upstream quirk comes with it: `setFailOpenWaitMode()` reads this
same key for `is_fail_open_mode_hold_enabled` while reading a different
profile setting, and no `Fail Open Wait Mode state` key exists. One key
flips both, which is why the attachment reports both as disabled.

</details>


The two cases above are not covered by either setting: under sustained
load the engine enters fail-open by itself, and the only remedy is less
load or more agent.


Nginx Proxy Manager's own open-appsec integration runs the same
attachment and the same agent and configures none of this, so it
inspects on the 50ms default. The window is a trade: longer waits cost
latency on every request, and failing closed instead would refuse real
traffic whenever the engine is slow.


What inspects a request, how a site is switched between those
inspectors, and what each one can and cannot see.

Engine internals are in [ENGINES.md](ENGINES.md); this file is about
the protection surface a site owner actually sets.


## One engine per site

A proxy host is inspected by exactly one thing, chosen per host:

| Choice | What runs |
|---|---|
| **Not inspected** | Nothing. Requests pass straight to the backend. |
| **CrowdSec - AppSec** | The CrowdSec AppSec component, in band. |
| **OpenAppSec - <profile>** | A shared open-appsec profile, tagged with its mode. |

The two engines are not combinable. Running both would mean two
verdicts on one request with no rule for which wins, so the API
rejects a host that names both, and the interface offers them as one
list rather than two switches.

open-appsec profiles carry their mode as a tag, because the same
profile name means different things depending on it:

| Mode | Effect |
|---|---|
| `prevent` | Blocks what it matches. |
| `detect` | Records what it matches, blocks nothing. |
| `prevent-learn` | Blocks, while still building the model. |
| `detect-learn` | Records, while still building the model. |
| `inactive` | The profile exists but inspects nothing. |

An `inactive` profile is not offered in the per-host list. A site
owner choosing protection should not have to know that one of the
profiles on offer is a profile that does nothing.


## Off means off, and there is only one off

There is a single disabled state, **Not inspected**. Earlier versions
had two that looked different and behaved the same, which made the
diagram unreadable: a site could be drawn amber for "watching" and
amber for "off".

What happens on save: the host's profile is detached, and its per-host
policy row is written `inactive` in the same statement. A host's mode
is `COALESCE(profile.mode, policy.mode)` -- with a profile attached
the profile wins and the policy row is never read; without one, that
row *is* the mode. Writing `inactive` is therefore correct in both
cases, which is why it is unconditional.

Two details make this reliable, and both are worth knowing if you read
the schema:

- The reset is unconditional rather than conditional on the incoming
  profile, so no shape of request can leave a stale row behind.
- `waf_policy.mode` defaults to `'inactive'` (migration 0069), so a row
  created without a mode named arrives switched off. Protection is
  something you choose, never something you get by saying nothing.

Existing rows are deliberately not rewritten by that migration. A host
with no profile and mode `prevent` is being inspected today, and
turning that off during an upgrade would remove protection somebody
relies on without asking. Saving that host in the panel settles it.


## Request bodies

`auth_request` cannot carry a request body. This is not a
configuration mistake to work around -- the subrequest is issued in
the access phase, before the body is read, and nginx will not hand it
one. A body-borne SQL injection is invisible to it.

So an inspected location does both:

```nginx
auth_request        /_rpm_appsec;        # the verdict: 2xx allow, 403 deny
mirror              /_rpm_appsec_mirror; # the body, for inspection
mirror_request_body on;
```

The `auth_request` leg decides. The `mirror` leg carries the body to
the same AppSec endpoint, including chunked bodies, so the rules that
need one can match.

AppSec reads the request it is judging from headers, since the
subrequest is not the original:

```
X-Crowdsec-Appsec-Api-Key    X-Crowdsec-Appsec-Uri
X-Crowdsec-Appsec-Ip         X-Crowdsec-Appsec-Verb
X-Crowdsec-Appsec-Host       X-Crowdsec-Appsec-User-Agent
```

`X-Crowdsec-Appsec-User-Agent` matters more than it looks. The plain
`User-Agent` on the subrequest is the bouncer's own, so sending the
client's on the wrong header -- or not at all -- makes every request
look like it has no user agent. That manufactured a `no-user-agent`
alert and a CRS 920180 on *every* request until it was fixed: 30
alerts from 15 POSTs, against 0 afterwards.

### Two bands, one engine

CrowdSec AppSec answers in two bands at once, which is why an
inspected site is drawn as protected rather than blocking:

- **In band** -- the request is refused now, with a 403.
- **Out of band** -- Core Rule Set rules score the request. Nothing is
  refused; scenarios fill, and a ban arrives later, enforced at IP
  reputation on subsequent requests.

A first probe can therefore be answered normally and still be what
gets the address banned a moment later.


## Narrowing what is inspected

Two different tools, often confused:

**Skip paths** (`cs_skip_paths`, per host) exclude path prefixes from
inspection entirely. Nothing is sent to the engine for a matching
request. Use it for a path that must never be interrupted -- a health
check, a webhook whose sender will not retry.

**Rule exemptions** (per host and path prefix) keep inspection on and
silence named rules. Use it for a path where one rule is wrong rather
than where inspection is wrong -- an admin page that legitimately
posts SQL-shaped text, say. Verified scoping: an exempt path returns
`942100 = 0` while a sibling path on the same host returns
`942100 = 2`.

Prefer an exemption. A skip path is a hole; an exemption is a
correction.


## Feeding the proxy's access logs to CrowdSec

AppSec sees single requests. Scenarios -- "this address has tried
forty admin URLs" -- need a *log stream*, so the proxy ships one:

```nginx
access_log syslog:server=<sink>,tag=nginx,severity=info combined;
```

This is a second access log, alongside the normal file. Measured on a
real fleet: 967 lines read, 967 parsed.

Only the collections this deployment can actually feed are offered in
the interface. A CrowdSec collection is parsers plus scenarios over
log lines, and one whose parsers expect logs a reverse proxy does not
produce cannot fire however correct its scenarios are. Offering it
would be a switch that silently does nothing. What is offered:
`nginx*`, `http-*`, `base-http-*`, `appsec-*`, `syslog-*` and
whitelists. What is filtered out includes `nginx-proxy-manager` (a
different log format) and `appsec-bot-challenge` (needs a challenge
flow this does not serve).

With the logs flowing, these instantiate and were observed doing so:
`http-probing`, `http-crawl-non_statics`,
`http-admin-interface-probing`, `http-wordpress-scan`.

### Verification status

Parsing and bucket-filling are measured end to end: lines are read,
parsed, and the scenarios above instantiate and fill.

The threshold crossing into a ban is verified by CrowdSec's own test
suite rather than in this project's lab, because every client a private
lab can generate is an RFC1918 address and `crowdsecurity/whitelists`
excludes those by design -- correctly, to stop an internal scanner
banning the office.

To confirm it on your own deployment, point a scanner at a public
hostname with `cscli decisions list` open. That is the one step a
private lab cannot do for you.


## Reloads

A configuration reload briefly opens a gap where a request can pass
uninspected. This is a property of the data plane rather than
something hidden: see [ADR 0011](adr/0011-reload-opens-a-waf-gap.md)
for why it exists and what bounds it.


## The community blocklist is empty and CAPI says 403

`cscli capi register` answering `403 Forbidden` is the Central API
rate-limiting your address. It is not a problem with the installation,
and re-registering makes it worse.

It is triggered by registering repeatedly from one IP — reinstalling,
or a container that restarts in a loop — and on a free account it
clears by itself in about an hour. Wait, then restart the CrowdSec
container **once** and check:

```
docker compose exec crowdsec cscli capi status
```

Deleting the engine from the CrowdSec console does not help and loses
the association: the limit is on the address, not the engine.
