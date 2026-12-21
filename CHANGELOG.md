# Changelog

Notable changes, newest first. Dates are release dates.

This project follows [semantic versioning](https://semver.org/) loosely
while it is below 1.0: the interface may still change between minor
versions, and anything that does will be said here plainly rather than
left for you to find.

## v0.9.3 — 21 December 2026

### An access list no longer breaks every apply

Creating one made the renderer fail, and with it every rollout
afterwards, whether or not it had anything to do with access lists. The
template reads the global allowlist, which lives on the bundle, and was
handed the access list alone; Go resolves a template field when the
template is executed rather than when it is parsed, so it built clean,
started clean, and broke only for the first installation to create an
access list.

Present in 0.9.0, 0.9.1 and 0.9.2. Only access lists ATTACHED to a host
enter the bundle, so an installation with one sitting unused is
unaffected until the day somebody attaches it. If you have an access
list you have not attached yet, this is the release to be on before you
do.

### The end-to-end suite runs again

It had not been runnable from a clean database, so its 205 checks were
guarding nothing -- which is how the defect above reached three
releases. The fixture could not build from nothing, the lab stack was
missing two services its own settings require, and the suite's wait
after an apply was shorter than the window it waits for, so the run
died mid-way and reported no failures because no checks had run.

### Measured, not fixed

A real configuration change refuses traffic on every host for about six
seconds while nginx reloads and the inspection attachment hands over its
workers. ADR-011 recorded this as a window where attacks passed through
unprotected and clean traffic was unaffected. Measured again now, the
opposite holds: nothing passes unprotected, and clean traffic is
refused. Unattended certificate renewal reloads, so it applies there
too.


### The agent's feed path is read, not assumed

The setup block shipped in 0.9.2 built the host path from a hardcoded
`/var/lib/docker/volumes/...`. That is right on Docker and names a
directory that does not exist under Podman, where volumes live beneath
`/var/lib/containers/storage` — so a Podman operator would have been
handed a path the agent accepts and then silently reads nothing from.
The screen written to prevent that confusion was creating it.

The control plane now reads its own mount table and reports what the
runtime actually used, so the answer is right on both without anything
having to detect which is in play. Bind mounts are handled by the same
route, and a path that cannot be resolved is reported as needing a check
rather than filled in with a guess.

Nothing else about Podman is supported or claimed. The product talks to
no container socket — deliberately, and it is said so in three places —
so the remaining questions are the orchestrator and whether rootless
user-namespace mapping breaks the `group_add` the agent panel depends
on. Neither has been tested.

## v0.9.2 — 21 December 2026

### The agent setup commands, filled in

Onboarding a Wazuh agent is four steps and a long runbook, and the step
that goes wrong is the one a panel can help with.

The field on the SIEM screen asks for the path RPM writes to, which is
inside the container: `/var/log/rpm/events.json`. The agent runs on the
host and cannot see that path at all — it has to be told the Docker
volume underneath. The two look interchangeable, the agent reports
success either way, and the feed stays empty. Days of this integration
went to exactly that mistake.

The screen now does the translation and hands over the `<localfile>`
block with the right path already in it, beside the compose fragment
that makes the live agent panel work at all.

It is not a wizard. Installing the agent and redeeming an enrolment
token stay on the command line, because both are privileged work on the
host and the token is a credential from a manager this product has no
relationship with. Those steps say what they need and link the runbook
rather than generating a command that cannot be right.

Three things it refuses to guess: a feed that is not on the stock
`rpm_events` volume is reported as untranslatable rather than guessed
at; the `wazuh` group id is shown with `getent` beside it, because 988
is common and not universal; and the compose fragment warns that a
pasted `volumes:` list replaces rather than merges, which would cost an
operator every other mount on that service.

Nothing on the Wazuh side changes. No decoder reload, no index change.

### Also

The README advertised the rollout engine as "attack on purpose", which
could be read as the product attacking something. `docs/FEATURES.md` has
said **prove blocking** since that wording was agreed; the README was
missed.

## v0.9.1 — 20 December 2026

### Which frontend saw the attack

Several nginx nodes can report to one control plane, and the control
plane is the only component that writes the event file — so a collector
saw one agent and, with more than one frontend, sources it could not
tell apart. The `host` field is the site that was attacked, not the
proxy that saw it.

The feed now carries the node, mapped by the decoder to:

    observer.name           the node's name in RPM
    observer.type           proxy
    observer.serial_number  the node id

`observer`, not `agent`: the agent is the transport and the frontend is
the witness. `agent.name` stays the control-plane agent, because that is
what shipped the event — and because `wazuh.agent.host.hostname` is how
provenance is proved on the manager, which overloading `agent.name`
would have made ambiguous as soon as a second frontend existed. All
three paths were verified against a live 5.0 index mapping before the
decoder was written; the index is `strict_allow_templates`, so an
unlisted path is rejected rather than merely unmatched.

The id travels with the name so that renaming a node in RPM does not
break correlation with everything already indexed under the old one.

`InsertWAFEvent` now returns the node it resolved, and the forwarder
uses that rather than repeating the lookup: two lookups would be two
answers the first time they disagreed, and nothing would have reported
the disagreement.

`observer.serial_number` and the audit identifier in `event.reason` are
cast with `to_string()`. Both arrive as integers and both target keyword
paths, where a numeric value is **dropped at the index boundary** — not
rejected, not logged. `observer.serial_number` was written in the same
map block as `observer.name` and `observer.type`: the two string fields
landed on every event and the integer one appeared in no document at
all, so the block looked like it worked.

The sample check now records the keyword paths this decoder writes and
fails when a numeric sample value reaches one uncast. It cannot observe
the index boundary — nothing we can run locally can — so the types are
recorded from a live 5.0 mapping instead. The shipped decoders cast 126
times for the same reason.

**Reload the decoder** to pick this up. No index change is needed.

The Exceptions screen said an accepted request went through
**unexamined**. It does not. An open-appsec exception takes `accept` or
`drop` only: `accept` stops the blocking, not the inspection or the
logging, and the engine offers no way to silence a finding. The screen
now says so, because an operator who adds an exception to stop the noise
and watches the noise continue has been told the wrong thing by us.

This matters more than it reads. Saving an exception whose comment
contains an apostrophe is rated **High, Remote Code Execution and SQL
Injection**, against the administrator who typed it -- the same shape as
the browser-header finding, one layer in: a legitimate field whose
ordinary contents read as an attack. Any severity can reach the panel
dataset from ordinary administration, so the integration's guidance to
threshold it at Medium was wrong and now reads Critical.

The control plane's own API now forwards under its own kind, on
`rpm-improved.panel`. An administrator using the panel generates engine
events, and on the lab those were **85% of the entire feed** — 25,493 of
29,980, mostly one browser matching the `priority` header Chrome sends
on every request. On the attack dataset they buried the 44 High and
4,299 Critical events beside them, and the first burst rule written
against this feed would have fired on that browser continuously and on a
real scanner never.

Nothing is dropped and severity is preserved: 5,088 of the reclassified
events are Medium, so a severity filter would have discarded the
management plane's middle band. Scoped to hosts whose upstream is the
control plane, so a tenant proxying their own application at `/api/v1/`
keeps their attacks — verified by driving the same path at a non-panel
host and confirming it still arrived as an attack.

A decoder that fails to parse costs the **feed**, not merely the change:
the engine keeps the previous version and ingestion stops entirely. Ours
cost 36 minutes of events on 20 December, against a longest natural gap
of three minutes, and they are not recoverable — the indexed timestamp
tracks the event's own, so nothing arrived late.

Updating decoder content is **two writes**: the document in the indexer
does not re-materialise it for the engine, which keeps running the
previous version until the materialised file is written and the manager
restarted.

## v0.9.0 — 20 December 2026

Multiple tenants, with people in them, and a platform owner who decides
what each tenant may use.

### Before you upgrade

Three changes can stop something that works today. None of them
announces itself at run time, so they are listed here rather than left
to be discovered.

**If you forward to a SIEM over syslog, it will stop.** The transport is
removed. Settings keeps `siem_host`, `siem_port` and `siem_protocol` as
dormant columns, and the server ignores them: no error, no warning, no
events. Point your collector at the event file instead -- it is one JSON
object per line, which Filebeat, Fluent Bit, Vector, Splunk's forwarder
and rsyslog's `imfile` all read. Everything a Wazuh agent does with that
file, those do too.

**If you have loaded our Wazuh content, reload all of it.** Every rule id
changed, the decoder gained an id, and `integration.json` did not exist
before this release. Old ids are not aliased; a manager holding the
previous set has fifteen rules that no longer correspond to anything we
ship.

**If you run a Wazuh 4.x manager, this release has nothing for you.**
Support is removed, not deprecated. 4.x cannot consume the Sigma content,
and the syslog receiver it would have needed was removed by Wazuh in
5.0.

One addition is worth making on purpose: to let the SIEM screen report on
the agent, `deploy/compose.yaml` mounts `/var/ossec/var/run` read-only
and adds the `wazuh` group. Confirm the gid with `getent group wazuh`.
Neither is required -- without them the panel says it cannot see, which
is accurate.

### Wazuh, and only Wazuh 5.0

Wazuh 4.x support is removed: its XML decoders and rules reached nothing
on a current manager, because **5.0 removed the syslog receiver
outright** and replaced the XML ruleset with Sigma content in the
indexer. `integrations/wazuh5/` is now `integrations/wazuh/`.

**The syslog transport is removed too.** It is what 4.x used, UDP loses
events silently — the first thing it drops under load is a burst, which
is an attack — and the file this product writes is one JSON object per
line, which Filebeat, Fluent Bit, Vector, Splunk's forwarder and
rsyslog's `imfile` all read as happily as a Wazuh agent does. The file
was always the better transport and is now the only one.

**The SIEM screen now shows what the agent is doing**, instead of four
hundred words explaining what it ought to do: connected or not, whether
it has found this feed, lines read, lines dropped, last check-in. It
reads the two state files the agent already writes, through a read-only
mount, and says plainly when that mount is missing rather than drawing
"cannot see" as "broken".

**A Sigma rule that could never fire.** `rpm-110021`, "protection was
weakened" — the highest-value detection in the set — matched
`waf.profile.update`, `exception.create`, `exception.update` and
`waf.mode.update`. The product emits **none** of those four. It now
matches eight real actions, and the build fails if any Sigma rule names
an action the product does not emit.

The same defect was in the product's own code: `kindOf` switched on
three action names that are never emitted, so the host timeline coloured
every protection change as plain `config` and looked correct, because
`default` is a real answer.

**Rule ids now follow the manager's own convention**, not ours:

    uuid5(NAMESPACE_DNS, "<type>/<name>/<version>")

Verified against two resources a real 5.0 manager assigned from this
package — `decoder/rpm-improved/0` and `integration/rpm-improved/0` both
reproduce exactly. This replaced an invention of ours,
`uuid5(uuid5(URL, repo), "<numeric id>")`, which no manager could derive
from a resource name. **Every id changed; reload any loaded content.**

**`integration.json` now ships.** The package had none, and a 5.0
manager cannot install content without one — there is no CLI that writes
it, so a reviewer had to do it by hand. `metadata.title` must be a slug;
a sentence is rejected by the manager. A test now requires the manifest
to list every shipped rule, because a rule present in the repository and
absent from the manifest is invisible to the manager, which reports
nothing about it.

**The decoder's parent did not exist.** It named
`decoder/integrations/0`, which no manager provides — of the 511
decoders a 5.0 policy ships, 377 use `core-wazuh-message` and none use
that. It would have loaded as an orphan: enabled, listed, never reached.

**A rule that could not be parsed at all.** `rpm-110029.yml` had
`event.provider` indented two spaces too deep. The action check reads
rules with regexes, so it found the actions it expected inside a file no
YAML parser would accept, and passed it. A parse gate now runs first:
every shipped decoder and rule is loaded by a real parser before any
other check reads it.

### One person, several tenants

Somebody who looks after three customers is now one account with a
membership in each, and **a role per tenant** — owner of their own,
read-only in a customer's. Before this they needed three accounts, three
passwords, and nothing tied them together, so "what has Sam done this
week" had no answer.

At **Tenancy → Users → Tenants**. Giving somebody a tenant they are not
already in stays with the platform owner; setting a role inside a tenant
belongs to that tenant's owner.

The user list now follows membership rather than the home column. It
used to list by `app_user.tenant_id`, so a person given a second tenant
worked there and never appeared in its list: the owner could not see who
had access, which is the question the screen exists to answer.

### A Wazuh rule that had never fired

Rule 110021, "somebody weakened protection", matched `exception.create`.
The action is `exception.save`. Nothing has ever emitted
`exception.create`, so carving a hole in a WAF produced the catch-all
level 3 and woke nobody — in every release that shipped the file.

It read correctly. Rules are not compiled, nothing reports a rule that
never matches, and the only way to find it was to compare the file
against the code by hand.

Added alongside it: alerts for lifting a block, changing an account,
changing **platform ownership** (level 12, the highest privilege here),
changing what a tenant may use, and discarding configuration. The build
now fails if a rule names an action the product does not emit.

### Fixed

- **A cancel wiped hand-arranged flow diagrams.** `flow_layout` cascades
  from `proxy_host` and was not restored, the same omission as
  `waf_policy` and `host_traffic`. A test now requires every table that
  cascades from a host to be either restored or listed as a deliberate
  loss with a reason, so the next one fails the build instead of being
  found by reading.
- **Progress bars had no track.** `--chip` was used in three places and
  defined in none; an undefined custom property with no fallback drops
  the declaration, so the element drew nothing and no error appeared.
- **The selected menu entry was the same teal as every icon on the
  screen.** Selection now has a tone of its own, with real contrast
  against the page, rather than sharing the brand colour.
- **Row actions are icons.** Three differently sized word-buttons per row
  made every row a different shape and the dangerous one no louder than
  the rest.
- **Docker builds no longer inherit the host's `node_modules`.** There
  was no `.dockerignore`, so a local install was copied over the Linux
  one the image had just made, and the build failed inside npm with no
  clear cause.

### What a tenant is allowed to use

A platform owner now grants each tenant its capabilities — the WAF, the
shaper, IP reputation, country filtering, caching, access lists, client
certificates — and the engines it may place sites on. At **Tenancy →
Tenants → Capabilities and engines**.

A capability is not a permission. A permission says whether a PERSON may
change something; a capability says whether their TENANT is allowed to
have it at all. An owner with every permission still cannot switch on a
shaper their tenant was never sold. Both are checked, in that order.

Engines became platform resources with per-tenant grants, so one engine
can serve several tenants. That was impossible while ownership and
permission were the same column. `node.tenant_id` stays as the tenant
that registered an engine; the grant decides who may use it.

Two rules that were deliberate choices rather than defaults:

- **Everything is granted, then narrowed.** Every tenant that exists
  keeps what it can do today, and a new one starts with all of it. The
  other way round reads as a fault rather than as a new tenant: its owner
  signs in, finds every protection control refused, and cannot tell an
  empty grant from a broken installation. An upgrade that quietly
  withdrew a capability would stop a site being inspected with a release
  note as the only warning.
- **Withdrawing something a live site uses is refused, and names the
  sites.** The alternative — withdraw it and let the next apply strip it
  from the rendered configuration — takes a WAF off a running site as a
  side effect of a billing change, which nobody watching either screen
  would connect to the other. The drawer shows what each withdrawal would
  touch before you try it, so the refusal is rarely how you find out.

Only what a request switches ON counts. A tenant without the cache grant
can still edit its sites: the panel sends a whole host on every save, so
gating on which fields are present would refuse every edit and explain
it by talking about caching to somebody changing a backend.

### Read-only users could turn protection off

A security fix, and the reason this release is 0.9.0 rather than 0.8.8.

Signed in as an account whose role was `viewer`, `PATCH /hosts/1
{"waf_mode":"inactive"}` answered 200 and the row in `waf_policy` changed
to inactive. The WAF stopped inspecting that site. `POST /apply` and
`POST /apply/cancel` answered 200 for the same account.

Authentication and authorization were separate: `/api/v1/` is wrapped in
a check that establishes WHO is asking, and each handler was left to
decide whether they MAY. Thirty-one did. The rest were complete, working
endpoints with no gate -- and a working endpoint is indistinguishable
from a correct one.

Forty-three handlers now say which permission they take. The WAF fields
of the narrow host PATCH take `policy.write` as well as `host.write`,
because deciding what protection MEANS is the distinction this codebase
already keeps, and the defect is what it was keeping it for. A test
refuses any future write route that does not say what it needs; it
counted fifty when it was written.

Shared machinery -- the GeoIP database, the blocklists every proxy
fetches, the CrowdSec enrolment, backups, updates -- is now refused to
anyone who is not a platform owner, checked once in the middleware
rather than in each handler.

**If you drive this with an API token**: tokens could already not change
protection or who may sign in, by design, and now that rule is actually
enforced on the routes that do those things. A token scoped `ban` still
bans, and a token scoped `write` still applies and rolls back.

### Nobody owned a fresh installation

`platform_admin` was granted by a migration to the oldest account, which
is correct when a version that already has users is upgraded and does
nothing at all on a fresh install: migrations run before anybody has
registered, so it matched no rows, and account creation never set it
afterwards.

Every installation created fresh has therefore had no platform owner --
unable to create a second organisation, with no error anywhere, the
button simply refusing. Nobody investigates a refusing button on a
single-organisation installation, because nobody asks it for a second
organisation.

The first account on an installation now becomes its platform owner, and
this release appoints the oldest account wherever none exists. A platform
owner can now appoint another, and standing down the last one is refused
rather than warned about.

### Four roles became three

`owner` administers an organisation and the people in it. `operator`
reads and writes everything in it except people. `viewer` reads.
`admin` is retired, and existing `admin` accounts become `owner`: an
admin already held settings, protection and bans, so the only thing
gained is managing people inside their own organisation, where demoting
them would take away what they have been using.

`operator` gained `policy.write`, which it deliberately lacked. Two tiers
were wanted, read-only and read-write, and a read-write user who cannot
change a WAF mode is not one. The argument for the old split is kept in
the code beside the role, for whoever wants it back.

Retiring a role took three goes to finish. The engine forgot it at once;
the role picker went on offering it, and `rpm-core user add` -- the only
way to make an installation's first account -- went on assigning it. Both
produced accounts that could sign in and do nothing, and neither logged
anything, because granting no permission is not an error anywhere in this
code. A test now walks the whole tree for anything that still writes a
retired role.

### Organisations and people have screens

There were none. Accounts could only be made with `rpm-core user add` on
the host, which is fine for the first account and useless for an
organisation whose administrator is a customer.

- **People** -- who may sign in, and what each may change. Owners add
  people, change roles, lock accounts out and remove them. Everyone else
  sees the list and is told plainly who does the changing.
- **Organisations** -- platform owners only, with the people and site
  counts of each, and a switch into one. The banner stays up the whole
  time you are inside somebody else's organisation, because editing a
  customer's sites on a screen identical to your own is how the wrong
  site goes offline. Switching reloads the panel: a dashboard from one
  organisation beside a host list from another is worse than a flicker.

The list of people did not say what any of them may do: `roles` and
`platform_admin` were never selected, so every account came back with
roles null. Harmless while the only caller printed what it was handed,
and misinformation the moment a screen showed it -- every person
appearing to hold no role, owners included, beside a picker defaulting to
the weakest one.

A disabled account looked exactly like an active one, for the same
reason: the field was there and never sent.

### One organisation at a time, everywhere else

- Alerts, health checks and attack-rate checks swept the first
  organisation only. They now sweep every one.
- An attack event was attributed to a fixed organisation. It is now
  attributed by the site it was against, then by the binding the agent
  that shipped it was given when it enrolled, then by the address that
  reported it.

  The middle step is there because the first two were not enough and the
  gap was invisible. Attributing by site name alone refuses everything
  aimed at the installation's bare IP -- which is most of what the
  internet sends -- and the address fallback could not help, because a
  node is registered by hostname and the agent reports by IP, so the two
  never matched. On a live installation that silently discarded about two
  and a half genuine attack events a minute: gone from the dashboard, the
  tallies, and the SIEM feed, with only a line in the log to say so.

  Refusing rather than misfiling is still the rule when nothing answers,
  because one customer's attack in another's dashboard is worse than a
  gap. It is simply not the common case, and treating it as one lost
  real data.
- The mail relay was a single value for the installation. Each
  organisation now has its own, falling back to `RPM_SMTP_HOST` so
  installations configuring mail by environment keep sending.
- Whether certificates may be issued was read from the FIRST
  organisation's setting, for every organisation's request. One customer's
  switch governed everybody's: off there and nobody could get a
  certificate, on there and everybody could, whatever their own setting
  said.

### The panel was never typechecked

`npm run build` ran esbuild, which strips types without reading them, so
the panel's TypeScript had never been checked by a compiler. Two real
errors were sitting in new code and a bundle was produced regardless.
`build` now depends on `typecheck`.

## v0.8.7 — 2026-12-18

- **The narrow host PATCH no longer reports a change it did not make.**
  `PATCH /hosts/{id}` decoded leniently and then answered, always,
  `{"id":N,"pending_apply":true}`. Send it a field belonging to the full
  host editor -- `client_max_body_size`, say -- and it wrote nothing,
  returned 200, and said an apply was pending. Nothing in that answer is
  false on its face. Nothing in it is true either.

  The cost was not the dropped field. A verification of an unrelated fix
  read that response, believed a change had been recorded, watched a
  later cancel "revert" a value that had never been set, and reported
  the fix as working. A lenient decoder turned a test into a story.

  The repair was already in the codebase: `decode` refuses unknown
  fields and carries a comment saying why -- "Silently ignoring a
  misspelled key means the setting someone thought they changed never
  changed, which they discover in production rather than in the
  response." This handler was not using it. It is now, and a body
  naming nothing it can change is refused rather than answered.

- **`pending_apply` is now the planner's answer, not a constant.** It
  read `true` after writing a mode an attached profile overrides, after
  storing a value identical to the stored one, and after ignoring a
  field it did not understand. The next apply would then reply "nothing
  to apply; the fleet already matches this configuration", and the pair
  read like a lost write. It now comes from the same `Plan` call
  `/apply` and `/apply/cancel` already make; when that cannot be
  answered the response says so instead of guessing.

- **Changing your password from the Account screen now works.** It had
  not. The screen sent `next`; the server reads `new`. The key was
  dropped without a word, `SetPassword` received an empty string, and
  the refusal that came back was "password must be at least 12
  characters" -- however long the password typed had been. The sign-in
  screen's own copy of the form had always had it right, which is why
  the forced change at first sign-in worked and this one never did.

  The same screen then said "Password changed. Other sessions stay
  signed in." Changing a password ends every session, this one
  included, deliberately: "Anything less is theatre." The message now
  says so.

  Found while auditing the handlers below, not by anyone using it.

- **Every handler now refuses a field it does not understand.** The
  `decode` helper has always existed and has always carried its reason;
  28 of the handlers were not using it. A body naming something the
  endpoint does not know is now refused, by name, instead of being
  dropped while the response reports success.

  Endpoints whose body may be absent -- `/apply`, `/apply/cancel`,
  `/geoip/refresh`, `/presence` -- discarded the decode error entirely,
  so "nothing was sent" and "something was sent that we ignored" were
  the same event. They use `decodeOptional`: no body is fine, a
  misspelled key is not.

  Converting them turned up one more mismatch before it could bite: the
  blocklist form posted the whole fetched row, `last_count` and `due`
  included, which would have started failing the moment the endpoint
  grew strict. It now posts the six fields it can actually edit.

  A test walks every file and fails on a handler that decodes the body
  directly, naming the file and line. The comment explaining why this
  matters predates both bugs it would have caught.

## v0.8.6 — 2026-12-18

- **Discarding changes no longer switches a host's WAF off.** The last
  release stopped a cancel reverting settings it had no business
  touching. This one stops it destroying per-host WAF intent outright.

  `waf_policy` was not in the restored set, and the omission was not
  neutral. `waf_policy.proxy_host_id` is `ON DELETE CASCADE` from
  `proxy_host`, which a restore does delete, so every policy row went
  with the hosts, the hosts came back, and the rows did not. Neither
  the old value nor the new one survived: no row.

  A host with a WAF profile was unaffected, because the profile already
  won. A host without one, protected by its own policy, resolved to
  mode `inactive` -- the deliberate default for a host nobody has
  configured, and a silent downgrade for one somebody has. `anti_bot`
  and `schema_validation` have no profile to fall back to at all and
  were lost on every host.

  Nothing reported it. A cascade delete inside a restore raises no
  audit event, so rule 110021 -- the one that watches for protection
  being weakened -- never fired, because nothing had weakened anything.
  A row had ceased to exist. The operator discarded a proxy-host edit
  and got exactly that, with every host still present.

  `waf_policy` is now restored like any other configuration table. For
  a snapshot taken before this release there is no `waf_policy` key to
  restore from, so those rows are held across the restore and written
  back unchanged rather than deleted -- the upgrade path, until one
  apply has run.

  Verified on a running host in both directions: with an old snapshot
  the policy survives a cancel; with a fresh one it reverts to the
  snapshot's value. Found and diagnosed by the Wazuh operators, reading
  our schema.

## v0.8.5 — 2026-12-18

- **Discarding changes no longer switches off event forwarding.** This
  is what caused the eighteen-hour silence v0.8.4 made audible.

  `tenant_setting` was in the list of tables a cancel puts back, and a
  cancel replaces whole rows: `DELETE`, then re-`INSERT` from the
  snapshot taken at the last apply. Only five of that table's columns
  are configuration. The rest describe how the installation is set up
  -- where events go, whether certificates are issued, whether the
  status page is on -- and none of it renders or waits on an apply.

  So somebody edited a proxy host, thought better of it, pressed
  **Discard changes**, and the whole row went back to a snapshot that
  predated the day forwarding was switched on. Forwarding stopped
  eight seconds later. Nothing failed; a cancel had succeeded. The
  confirmation said "discard every change made since the last apply",
  which was true, and which an operator reads as "discard my host
  edit", because that is what they just did.

  A cancel now puts back only the columns that reach the rendered
  configuration: the GeoIP database, the global allowlist, trusted
  proxies, and the WAF failure mode and timeout. **The allowlist and
  trusted proxies are still reverted** -- they render, and tightening
  one then cancelling an unrelated edit is still one operation to
  understand. What a cancel no longer touches is SIEM forwarding,
  ACME, the status page and the trial settings.

  Snapshots taken before this restore correctly: the blob is unchanged
  and holds every column either way, and the restore now reads a
  subset of it.

  Diagnosed by the Wazuh operators from three facts we had called
  irreconcilable, including a stored timestamp that appeared to move
  backwards. It moves backwards because it is restored verbatim.

## v0.8.4 — 2026-12-18

- **A feed that stops is no longer the quietest thing in the process.**
  Forwarding went off on a running installation and stayed off for
  eighteen and a half hours with nothing said anywhere. `siem_enabled`
  had become NULL while `siem_file` stayed set: forwarding off, a
  destination still configured, nothing failed, so nothing logged.
  The database kept recording attacks, the file was still there, the
  panel still showed a path. The only symptom was a line count that
  stopped moving, found while re-measuring a probe rate for a
  documentation fix.

  A destination configured with forwarding off is a contradiction, not
  a configuration, and it is now reported at WARN -- on that state at
  startup, and on every on/off transition, once per change rather than
  once per twenty-second reload.

  This does not explain the NULL. No path in this repository writes
  one: the settings upsert coalesces every nullable column precisely
  to stop a partial save clearing what it did not mention, and the two
  other writers touch only their own fields. That remains open. What
  is closed is the silence.


- **The Wazuh agent goes on the control-plane host, and one is enough.**
  The integration guide said "an agent on the proxy host", which holds
  only when `rpm-core` and the proxy share a machine — as they do on
  the lab it was written from. Split them, the normal shape once there
  is more than one frontend, and that instruction puts the agent
  somewhere no event file is ever written. It finds nothing, reports
  nothing, and nothing on either side explains why: the frontend is
  serving traffic, the feed is filling, and the agent is tailing a path
  that will never exist.

  Every proxy ships what open-appsec saw to the control plane on 1514,
  and the control plane is the only component that writes the file —
  node agents never write one. One frontend or nine, there is exactly
  one Wazuh agent, and it belongs where `rpm-core` runs. Said in the
  guide and in the forwarding panel.

- **Two claims in the Wazuh 5.0 guide corrected.** It said the probe
  figure was "measured on a two-node lab". The lab has one node, and
  the probe is one request to a single loopback endpoint on the
  control plane -- not one per node, not one per site -- so the figure
  is the same on nine frontends as on one. As written it invited a
  reader to double a number with nothing to double.

  It also stated that Wazuh's logcollector runs as root. That was our
  inference from the common case, presented as fact about somebody
  else's deployment, in the one section where being wrong means the
  file cannot be read at all. It now says what we actually know and
  defers to the operator.

## v0.8.3 — 2026-12-17

- **The panel could not save the only transport Wazuh 5.0 accepts.**
  Switching forwarding on and naming an event file — exactly what our
  own integration guide tells an operator to do — was refused with
  "set the collector's address", demanding a network collector that a
  5.0 manager does not have. The file transport shipped in 0.8.0, was
  reviewed across five rounds by the people who needed it, and nobody
  took the one path through the panel that an operator takes.

  Worse where it was already configured: because a save sends the
  whole settings object, an installation forwarding to a file **could
  not save any setting at all**. Geolocation, the status page, ACME,
  the WAF failure mode — every one refused, for a SIEM field the
  operator had not touched.

  Either destination is now valid, or both. Neither is still refused,
  because that really is forwarding to nowhere.

- **A bad event-file path is refused where it is typed.** **Test**
  validated the path and **Save** did not, so a path Test would reject
  could be stored and look accepted — the only later sign a warning in
  the log when the first event failed to write.

- **The forwarding screen says how events reach Wazuh, and why no
  Wazuh address appears on it.** RPM never speaks to a Wazuh manager:
  it appends to a file, an agent installed on the host tails that file,
  and the agent does the talking over mutual TLS on 1517. None of that
  was written down, so the empty collector address above read as a
  setting somebody had forgotten to fill in — and the obvious repair,
  typing the manager's address into it, points a syslog sender at a
  port 5.0 no longer listens on. The section now gives the three steps,
  names the `<localfile>` block the agent needs, and says plainly that
  enrolment happens with `agent-auth` on the host, outside RPM. Why
  the host and not a sidecar is given as a reason rather than a rule:
  a Wazuh agent is a host agent, and its other modules watch the
  machine. A sidecar sharing the volume still works where you cannot
  install on the host, and we say so rather than forbidding it.

- **The forwarding settings no longer lead with a dead transport.**
  The section opened with a collector address, a port pre-filled with
  514 and a UDP selector, and put the file last under "Also write
  events to a file" — teaching the layout that the network is the path
  and the file an extra. On Wazuh 5.0 it is the other way round. The
  file comes first now, with where it lands on the host, what reads
  it, and why the network boxes below it reach nothing on 5.0. The
  test button matches the other buttons on the page, and the pointer
  to the decoders names `integrations/wazuh5/` as well as the 4.x one.

## v0.8.2 — 2026-12-17

Nothing in the five images changed from 0.8.1 — this release exists so
the Wazuh integration content and the product it describes carry one
version number instead of two.

- **The event file's permissions are documented as measured.** A
  collector agent reads `events.json` from the host, and the file is
  mode `0640` owned by uid `10001`, group `65533` — **neither of which
  has an account on the host**. So it is readable by root and by
  nothing else; there is no group to join by name. An agent confined
  to a non-root user needs that gid numerically, or a bind mount it
  owns. This was checked on a running host rather than reasoned about,
  after an earlier draft of the same paragraph said "or a member of
  that group", which is not true here.

- **The `rpm_events` volume name does not depend on your directory.**
  `deploy/compose.yaml` pins `name: rpm`, so the host path
  `/var/lib/docker/volumes/rpm_events/_data/events.json` is the same
  on every stock installation. Said plainly because a collector writes
  that path into its own config and cannot re-derive it later.

  Decide between the volume and a bind mount **before** enrolling an
  agent. Changing it afterwards moves the file while every other
  symptom stays healthy — RPM still writes, **Test** still passes, the
  agent still runs, and the old inode sits there with nobody appending
  to it.

- **A health probe is categorised as `web`, not `configuration`.** It
  is an HTTP request to a loopback listener; nothing about it changes
  configuration. Copied from the audit block and not read again —
  the same way the confidence mapping inherited the severity
  vocabulary in 0.8.0. Nothing selects on it: every rule matches
  `event.dataset`.

## v0.8.1 — 2026-12-17

- **Upgrading to 0.8.0 could make cached pages return 500.** The proxy
  image installs nginx from Alpine's package and never pinned the uid
  that package creates, so the same Dockerfile produced `100:101` in
  0.7.8 and `101:102` in 0.8.0. The proxy cache lives on a volume that
  survives the upgrade and nginx writes its directories mode `0700`, so
  the new nginx could not read the cache the old one left behind.

  **A cached site returned 500 to every request.** That is worse than
  it first looked here: a half-repaired cache gives an occasional 200
  and reads as intermittent, which is how this was first described,
  but a site whose cache directories were all written by the old uid
  serves nothing at all. Measured on a lab afterwards: fifteen
  requests, fifteen 500s, and the only clue a `[crit]` line in the
  proxy's error log after an upgrade that changed nothing about that
  site.

  The proxy now checks the cache's ownership at startup and takes it
  back when it does not match, saying so in its log. An installation
  already on 0.8.0 and seeing this repairs itself on the upgrade to
  0.8.1 — there is nothing to run by hand, and nothing to clear. Only
  installations with caching enabled were affected; 0.7.8 and earlier
  are not, and upgrading straight from them skips the broken window.

## v0.8.0 — 2026-12-17

- **Wazuh 5.0 is supported, over a transport that exists.** 5.0 removed
  the syslog receiver outright, so every installation pointed at a 5.0
  manager on port 514 was talking to nothing. Events can now be written
  to a file — one JSON object per line, no syslog header, rolled at
  64 MB keeping one generation — for a Wazuh agent on the proxy host to
  read and ship over mutual TLS. Independent of the network sink; an
  installation can do either or both. Set it under **Settings → SIEM and
  XDR forwarding**, and press **Test**.

  `integrations/wazuh5/` holds a decoder mapping every field to a Wazuh
  Common Schema path, nine Sigma rules, and `sample-events.json` taken
  from a running installation. The 4.x XML in `integrations/wazuh/` is
  unchanged and still works.

  5.0 discards an event that matches no decoder **silently** — no error,
  no warning, no dead-letter queue — so a broken integration produces a
  perfectly healthy looking pipeline. The README says how to prove
  delivery rather than assume it.

- **Our own health probe is no longer reported as an attack.** The
  control plane asks each node whether it is alive over a loopback
  listener; open-appsec inspects that request like any other and rates
  it `Info`. The panel has always hidden these and kept them out of the
  attack tallies, but the SIEM feed sent them on as ordinary attacks —
  where a collector's rules for "an attack was detected and not blocked"
  and "aimed at the bare address" both matched, continuously, forever.
  Measured on a two-node lab: six a minute, 8,640 a day, roughly 17,000
  findings, half of them at high severity.

  **If you already consume this feed, your rules need a look.** These
  events used to arrive as `"event": "attack"` and now arrive as
  `"event": "probe"`; under the Wazuh 5.0 decoder that is the
  `rpm-improved.probe` dataset rather than `rpm-improved.waf`. Still
  forwarded, not dropped: they are the only signal that says a node's
  inspection path is working at all, and an absence of attacks is
  ambiguous where an absence of probes is not.

  The shipped rule for "detected but not blocked" also gained a
  severity floor, high and critical only. In detect mode the engine
  rates ordinary traffic Medium on every request, so without one that
  rule fired on all of it, at high severity — 960 an hour on the same
  lab, none of them an attack. Reverse it if you disagree; it is your
  detection.

- **Saving one setting no longer clears the others.** Settings are
  written as one whole object, so a caller that wanted to change one of
  them sent the other fourteen empty — and the save believed it. Saving
  the WAF failure mode switched SIEM forwarding off, silently.

  Eleven of the fifteen are nullable and are now coalesced in SQL. The
  other four cannot be defended there, because a missing JSON key and a
  deliberate zero arrive as the same int, the same empty string, the
  same nil slice; two of those four are the global allowlist and the
  trusted proxies, and clearing those turns every address rule, country
  rule and ban into a suggestion. The request is now decoded on top of
  the stored row instead of into a blank one, which covers all fifteen.
  An explicitly empty list still empties the setting: "leave it alone"
  and "empty it" are different requests, and only the second is written
  as `[]`.

  The panel sends the whole object, so it only ever bit API callers and
  anyone saving a single field.

- **Severity `Info` is a rating, not a gap.** It used to fall into the
  same bucket as an event whose severity was never recorded, so the two
  could not be told apart or filtered for.

- **The event file is confined.** Its path is an operator setting, and
  an operator setting that becomes an arbitrary file write is a
  privilege escalation for anyone who reaches the panel. It is now a
  filename directly under `/var/log/rpm`, which is where the volume is
  mounted; a subdirectory or a `..`-escape is refused with a reason
  rather than quietly relocated. A file moved or removed underneath the
  process — logrotate without `copytruncate`, an operator tidying up —
  is now noticed instead of being written into an unlinked inode
  forever.

## v0.7.8 — 2026-12-16

- **Geolocation works without a signup form.** DB-IP's free country
  database is now the default on a fresh install: no account, no key,
  MaxMind's own MMDB format, CC BY 4.0. Country rules, the attack map
  and every per-country view previously did nothing until somebody had
  completed a stranger's signup — a security feature switched off by
  default in all but name.

  Checked against the real file, not assumed: `DBIP-Country-Lite`, with
  `country.iso_code` at the path the rendered config already reads, and
  8.0 MB against GeoLite2-City's 60.5 MB — weight that travels to every
  proxy in every bundle. Proven end to end: fetched, applied, and nginx
  started with it.

  **Existing installations keep the feed they chose.** Migration 0082
  writes every current choice down explicitly, so the new default only
  ever answers for a tenant created from here on.

- **Fetch and Use are separate buttons, per feed.** Fetch pulls a copy
  from that feed and shows what it holds; Use names the feed every later
  refresh reads from. They were one button, so the only way to see what
  a feed held was to adopt it first — and the only way back was to adopt
  the old one again and download it a second time. The feed in use is
  marked in green.

- **A source that cannot be used now says why.** The CrowdSec row showed
  a name and a size while the API was already sending the actual reason
  and the screen discarded it. On a default install the reason is
  specific: CrowdSec only downloads a GeoIP database once the
  `geoip-enrich` parser is installed.

- **The refresh audit line names the feed.** It read "downloaded from
  MaxMind" whatever the source actually was, so the trail disagreed with
  the database it described.

- **Click any attacking address to find out who it is.** Every source
  address — attacks list, live feed, attack details, unblock queue — now
  opens a panel with what this installation has seen from it beside what
  the registry says: owner, netblock, AS, and the address to report
  abuse to. It speaks WHOIS on port 43 rather than calling a lookup
  service, because such a service would see every address you
  investigate, which is your incident history. Answers are cached for a
  week, since the servers rate-limit hard and registration data moves on
  the order of years.

- **Every attack says which country it came from.** Flag and name in the
  lists, not only on the map, resolved when the row is served so it
  answers for events already recorded.

- **Use means in force, not merely chosen.** It set the feed and
  stopped, leaving the installation answering from the old database with
  nothing on screen to say so. One click now names the feed, fetches
  from it and applies it. Fetch stays the narrow act. A copy under a day
  old is reused rather than fetched again, so comparing feeds does not
  spend MaxMind's per-key download budget.

- **Automatic refresh never ran for a feed without a licence key.** The
  scheduler required one whatever the feed, so DB-IP and CrowdSec were
  never due: auto-refresh was switched on, reported no error, and did
  nothing while the database aged. It also now defaults to on for new
  installations, which it could not sensibly do while every feed needed
  somebody's licence key.

- **A dialog that asks one question no longer fills the window.**
  `Drawer` had accepted a `fit` prop since it was written and never put
  it on the element, so seven dialogs ignored it.

- **A log line took a query parameter unescaped.** Found by CodeQL and
  fixed rather than accepted: a query string can carry newlines, and
  these logs are evidence that gets forwarded to a SIEM.

## v0.7.7 — 2026-12-15

- **Uptime is measured from where a visitor stands.** The health checker
  runs in the control plane, which is not on the network a proxied
  backend usually lives on — so for any such backend it answered
  permanently "down" while the proxy reached it perfectly and the site
  served 200. On this lab: 554 checks, 554 failures, an outage open for
  eighteen hours, the site up throughout. **That number reaches the
  public status page.**

  The proxy now counts what each request's backend actually did, and
  where both signals exist the real one wins. Each figure says which it
  is. Same host, side by side:

  ```
  2026-12-14    0.00%   198 samples, 198 failures   source=probed
  2026-12-15  100.00%     8 samples,   0 failures   source=observed
  ```

- **A probe no longer judges what it cannot see.** A name the checker
  cannot resolve is a fact about where the checker stands: recorded as
  unknown, opening no outage and reaching no status page. Narrow on
  purpose — a refused connection and a timeout are still failures,
  because a visitor would meet those too.

- **A SIEM can act.** `POST /api/v1/sources/ban` and `/allow`, behind a
  `ban` scope that can do nothing else — the same token answers 403 on
  `/hosts`, `/settings` and `/apply`. Decisions are attributed to the
  token's name and expire. `integrations/wazuh/rpm-ban.sh` wires it to
  Wazuh's active response. See [docs/SIEM.md](docs/SIEM.md).

- **The access log says what the backend did.** `upstream_status` and
  `upstream_addr`: without them a 502 could be the backend failing, the
  proxy failing to reach it, or the WAF refusing — three faults with
  three fixes, recorded identically.

## v0.7.6 — 2026-12-15

- **SIEM and XDR forwarding.** A copy of every attack, and optionally
  every configuration change, sent as syslog to a collector you already
  run. Configured under **Settings → SIEM and XDR forwarding**, with a
  test button that says plainly what UDP can and cannot prove.

  Decoders and rules for Wazuh ship in `integrations/wazuh/`. The
  decoder hands the JSON to Wazuh's own, so every field becomes one you
  can write a rule against. The rules rank **an attack that was not
  blocked above one that was** — a refused attack is the system
  working; an attack in detect mode is one nobody stopped.

  It never blocks the caller: a collector that stops answering must not
  slow down storing an attack. The record is the database; this is a
  copy. See [docs/SIEM.md](docs/SIEM.md).

- **The Attacks screen and the map refresh themselves.** Both answered
  "what is happening" with data fetched when you opened them, so the
  answer aged while you watched it. Five seconds, on by default, with
  one control on both screens. Off is remembered per browser, and a
  hidden tab is not polled.

## v0.7.5 — 2026-12-15

- **An attack on a name you do not manage was never counted.** The
  event was kept — a request for a domain nobody configured here is
  often the first sign that something is pointed at this proxy that
  should not be — but the daily rollup's primary key cannot hold a
  NULL, so every one of them was refused and logged as "storing an
  attack event failed". On a quiet lab that was 85 errors a day and
  6,172 of 27,773 events, so the dashboard's chart was missing 22% of
  its attacks without saying so.

- **An attack on the map opens.** The map showed you an attack and had
  nothing more to say about it; the Attacks screen opens the payload,
  the rule that matched and a one-click exception. Both feeds on the
  map now open the same thing.

## v0.7.4 — 2026-12-14

A phone layout, instead of a window layout let out at the seams. Every
change is inside a media query; the desktop measures identically before
and after.

- **The menu did not work on a phone.** `.nav` sits at z-index 60 and
  `.scrim` at 150, so the drawer opened *underneath* its own backdrop
  and every tap meant for a menu item landed on the scrim, which closes
  it. A bug, not a complaint about style.

- **The header was three lines tall.** The eyebrow — an uppercase
  sentence at .16em tracking — wrapped to three lines and pushed the
  title below the fold of its own header. About 110px, now 56.

- **The title read "Dashb".** An empty flex spacer was taking the free
  space and the title block had no grow of its own.

- **A proxy host was a column of label/value pairs**, five statuses as
  five near-empty rows, one host filling the screen twice over. The same
  five facts read as a strip of chips: 600px down to 191.

- **The apply button** was the largest thing on screen and is the rarest
  thing to press. It reads "Apply" on a phone, and keeps its amber
  pulse. **The burger** was 36px, below every touch-target guideline,
  and it is the way to every other screen; it is 44 now. **The tiles**
  came one per row, so six of them were a page and a half of scrolling
  to learn that nothing is wrong; two columns now.

## v0.7.3 — 2026-12-14

- **A cache profile is called what you call it.** "Static 10 minutes"
  was refused, because the profile's name *was* the nginx zone name and
  had to survive nginx's rules for one. The zone comes from the
  profile's id now, and the name is just a name.

- **"What was changed" has never worked.** The apply dialog reported
  "Nothing was recorded since the last apply" every time, because the
  query behind it failed on every call — `audit_log.object_id` is text
  and every id it was compared against is bigint — and the caller
  discarded the error. It reads as a fact about your fleet rather than
  a fault, which is why it went unnoticed.

- **The global allowlist reaches access lists.** It already bypassed
  country rules, maintenance mode and reputation bans, and then stopped
  at the login prompt — so the address you administer from could still
  be locked out by a list it was never meant to be subject to. What it
  does and does not override is written where it is read, including
  reputation bans, which the old copy never mentioned.

- **Certificates and the public status page are settings, not files on
  the host.** Issuance on or off, the contact address, the authority,
  whether `/status` is published and its heading. No restart: the
  routes register always and answer 404 until the page is switched on.

- **Three failures stopped hiding.** A save that the server refused now
  says why instead of looking like a dead button; a stuck plan query
  logs rather than reporting an empty list; and the panel's presets read
  as a list rather than a wall, with what each one gives up as its own
  column instead of text that appears only once it is switched on.

## v0.7.2 — 2026-12-14

- **A node that loses its inspector puts itself back.** When the
  inspection agent goes away and returns, the attachment can fail to
  re-register and leave every site on the node dead — measured still
  dead two minutes later, untouched, with a proxy restart the only
  cure. A watchdog in the proxy now notices and does that restart
  itself, recovering in about ninety seconds with nobody watching. It
  gives up after three attempts rather than flapping, because an agent
  that is down is not something restarting the proxy can fix.
  `RPM_WATCHDOG=false` switches it off.

- **Errors say what happened.** The panel threw
  `new Error(body.error || r.statusText)`. HTTP/2 carries no reason
  phrase, so over HTTP/2 every error that was not our own JSON became
  a red box with nothing in it, and a save that failed validation
  looked exactly like a button that did nothing.

- **An apply no longer makes the panel report failures at itself.** A
  WAF policy change takes the proxy out for about four seconds —
  measured, seventeen consecutive dead connections. A panel published
  through the proxy it configures rides that out now instead of
  showing "Failed to fetch".

- **The failure mode is a setting, not a file on the host.** Settings →
  Protection, beside the inspection window, saying what each choice
  costs — including that fail-closed refuses a host set to detect.

- **The WAF stops breaking two things this product needs.**
  `/.well-known/acme-challenge/` and `/__rpm/probe` are exempt on every
  host. Refused, neither failed in a way that pointed at protection:
  certificates silently stopped renewing, and healthy nodes showed as
  down. There is also an **RPM Improved** preset for the panel's own
  API, to apply to whichever host publishes it.

- **CrowdSec says why the Central API refused.** A 403 was arriving as
  "registration failed" with the reason discarded. It now prints what
  cscli said, and explains that a 403 is the Central API rate-limiting
  the address, which clears by itself and which re-registering makes
  worse.

## v0.7.1 — 2026-12-14

- **An install that does not work no longer prints "Installed."** A
  clean install re-test reused a database volume from an earlier one,
  so Postgres refused the newly generated password and rpm-core
  crash-looped. The installer printed a single warning line, then the
  full success message, and exited 0. It now says the installation is
  not working, names a stale `rpm_pgdata` volume when it finds one,
  gives the command for each case, and exits 1.

- **`.env.example` named a node agent URL that cannot work.**
  `RPM_NODE_AGENT_URL` shipped as `https://rpm-proxy:9443`; the agent
  serves plain HTTP there and a TLS handshake against it fails. Nothing
  broke, because compose sets `http://` and overrides the file, but
  anyone reading `.env` to understand the system was reading a lie.

- **Version examples name the current release again.** The docs still
  said 0.6.2 after v0.7.0 went out.

## v0.7.0 — 2026-12-14

- **Inspection fails closed.** open-appsec serves a request it could
  not inspect in time, and Nginx Proxy Manager's integration keeps that
  default. A product that exists to refuse attacks should not serve one
  because its engine was busy, so this refuses.
  `RPM_WAF_FAIL_MODE=open` restores the old behaviour.

  Know the cost before upgrading: **if the inspection agent dies, the
  node stops serving entirely** — no refusal, no response, every site
  on it — and it stays down after the agent returns until you run
  `docker compose restart rpm-proxy`. `docs/PROTECTION.md` leads with
  this.

- **The WAF was never inconsistent; it was never finished applying.** A
  mode change takes roughly half a minute to be enforced. Every probe
  fired sooner passed, and restarting the proxy made the wait longer
  rather than shorter. The apply message and the docs now say so, and
  the agent applies a new policy the moment it lands instead of waiting
  to notice it — about fifteen seconds off, and deterministic.

- **What makes the engine let something through is written down.** Two
  cases no setting covers: five failed inspections in twenty seconds,
  or agent CPU above 85%, put it into fail-open by itself.

## v0.6.2 — 2026-12-13

- **"Attack" means one thing now.** The map, its tiles and the live
  tail counted every recorded detection, so a host in a detect profile
  counted its own API calls: 5377 recorded and "25.8% of all traffic
  was an attack" on an installation whose attacks were 32 events out of
  15,562 requests. High and critical is what the engine was confident
  about, and that is what these screens mean. Events are still stored
  at every severity, and the live tail offers "everything recorded".
- **The panel's own API is exempt from inspection.** Publishing the
  panel through its own proxy and then putting a WAF profile on it
  meant inspecting the control plane's own traffic — noise at best, a
  locked-out administrator at worst. A narrow exception is created
  once, appears on the Exceptions screen, and stays deleted if removed.
- **Your account saves like Settings.** It had a Save button of its
  own that wrote the change without clearing the page, so saving a
  phone number and leaving still asked whether to keep it.
- **A single sample draws something.** Three dashboard panels said "a
  line needs two" and drew nothing, which reads as broken rather than
  young on a small or new installation.


- **The Attacks screen shows attacks.** A host in a detect profile
  records everything the engine finds faintly odd; on one installation
  that was 3873 Medium detections, nearly all of them the panel's own
  API calls, burying 28 High and 4 Critical. The profile's confidence
  setting governs what is *blocked*, not what is logged, so the screen
  now chooses: high and critical by default, with critical-only,
  medium-and-above and everything-recorded one selection away. Nothing
  is discarded.
- **The release run no longer announces anything.** It was labelled
  "INITIAL PUBLIC RELEASE" for whichever version was current, which
  meant editing it every release and asserting something that was true
  once. It is the tag now.

## v0.6.1 — 2026-12-13

### Fixed since v0.6.0

- **CrowdSec no longer crash-loops when it cannot reach the hub.** It
  exits `FATAL invalid hub index` without one, and the image shipped
  an empty hub directory — so a host behind restricted egress, or one
  that met the CDN's 403 under load, got no reputation engine and a
  restart loop. The index is fetched at build time, and if there is
  still none at startup an empty one is written: empty parses, so the
  container starts and the next update fills it in.

## v0.6.0 — 2026-12-13

The first public release. v0.5.9 is withdrawn: its protection did not
protect anything.

### Why v0.5.9 is withdrawn

- **open-appsec was given its policy in a directory it does not read.**
  The agent loads `/etc/cp/conf/local_policy.yaml`, which it creates
  itself; we wrote to `/ext/appsec`. The policy was rendered correctly
  on every apply and ignored, while the panel showed whichever profile
  had been chosen. No site was ever inspected by it.
- **CrowdSec never registered with the Central API.** Console
  enrolment was refused and the community blocklist — which is what
  CAPI provides — was absent.
- **Attack events had nowhere to go.** `RPM_EVENTS_TARGET` was unset,
  so the Attacks screen stayed empty on an installation that was
  refusing requests.
- **The default profile did not block.** A new host took
  "Prevent-high", whose mode is prevent-*learn*: it builds a model and
  lets everything through while the dashboard counts the site as
  protected. The default is "Prevent, critical only" now.
- The CrowdSec console panel offered to enrol when a key was already
  stored, and its refresh control sat apart from the other actions.

Verified on a brand new database: one tenant, one node, eleven
profiles, a default that prevents, the policy reaching the agent, an
attack refused and the site served.


The first public release. v0.5.8 is withdrawn: on a fresh
installation the WAF could not be selected and IP reputation did
nothing.

### Why v0.5.8 is withdrawn

Everything here was found by installing it and then using the panel.

- **No WAF profiles.** The host editor builds its engine list from the
  profiles in the database, and the migrations that seed them read
  `FROM tenant t` — which matches nothing on a fresh database, because
  the tenant is created at startup, after migrations run. open-appsec,
  the main protection, could not be chosen at all.
- **IP reputation rendered to nothing.** Turning it on for a host
  changed no configuration, so there was nothing in the diagram and
  nothing to apply. Rendering is gated on a global switch the compose
  file never set, and CrowdSec itself sat behind an opt-in profile
  while the panel offered its features regardless.
- **The CrowdSec panel could read but not write.** It said so, and
  named the two variables it needed; nothing set them. A bouncer key
  only queries decisions — adding or removing one needs a machine
  account.
- **Error pages** carry the mark at the size the refusal page uses.
- **The flow map** drew a frontend column for a fleet of one.

### Keys

`deploy/lab/compose.yaml` carried a working bouncer key and machine
password as literals. Both come from the environment now. A key in a
published file is a disclosed key, whatever it guards.


The first public release. v0.5.7 is withdrawn: almost nothing in
`.env` reached the software, no installation could be upgraded, and
certificates could not be issued.

### Why v0.5.7 is withdrawn

Found by installing it from GitHub on a clean host and then using it.

- **`.env` did nothing.** The compose file read it only for `${...}`
  substitution, so 73 of the 91 documented variables never became
  environment variables in any container. Certificates, branding, the
  block page, trusted proxy headers and the unblock form were all
  documented instructions with no effect. Every service takes the file
  now.
- **An installation could not be upgraded.** Running the installer
  again where it already lives died on port 80 — held by the
  installation being upgraded. The check is for fresh installs now.
- **`RPM_AGENT_ENABLED=true` turned the agent off.** The entrypoint
  tested `= "1"`, so the documented value stopped the agent starting
  at all, with no warning, and every apply afterwards failed with
  "node local unreachable".
- **The agent died on credentials it did not need.** `RPM_AGENT_CA`,
  `_CERT` and `_KEY` were tested for being set rather than readable,
  and their documented defaults name files no local proxy has.
- **ACME aimed at the wrong port.** This compose file put `rpm-core`
  on 8080; the image's `EXPOSE`, the lab and the ACME and counters
  defaults all say 8081.
- **The agent reported `dev`**, whatever release it came from, in the
  column that exists to say what each frontend is running.

Verified end to end on a clean host: install from GitHub, first
administrator, publish the panel, upgrade in place, request a
certificate from Let's Encrypt, and serve HTTPS with a chain that
verifies.


The first public release. v0.5.6 is withdrawn: it could not be
installed, set up, or used.

### Why v0.5.6 is withdrawn

`install.sh` had never run against a published release, and the
production `compose.yaml` had never run at all — the lab uses its own.
Running both end to end on a clean machine found eight faults, each
enough to stop a new user by itself: the installer refused to run on
Alpine, the compose file was invalid, the panel was unreachable, the
first administrator could not be created, the first apply had nowhere
to deliver, and the first bundle was never adopted. All are fixed and
the whole path is verified on a clean machine.

### Also in this release

- **The refusal page is ours, always.** open-appsec writes a 274 KB
  vendor page from inside its own module. The filter that replaces it
  was rendered only for hosts with the WAF on — and the attachment's
  agent reloads its policy on its own schedule, so the vendor page
  reached visitors in the gaps. It is rendered for every host now.
- **The refusal page carries a way out.** A large centred code, the
  product's mark, the reference, and — when `RPM_UNBLOCK_FORM` and
  `RPM_UNBLOCK_URL` are set — a button that files a review request.
  Setting those up is part of the documented procedure now.
- **Settings stopped asking to save changes nobody made.** The
  location card loads separately and reported its value after the page
  had taken its baseline, so the arrival looked like an edit.


The first public release.

### Since v0.5.5

- **CrowdSec is attributed properly.** It had one line in a dependency
  list. The Hub content downloaded at runtime (MIT) and OWASP CRS as
  packaged by CrowdSec (Apache 2.0) were not acknowledged at all, and
  CRS is what inspects a request body when a site uses CrowdSec
  AppSec.
- **The enrolment command is readable.** It was rendered with the
  one-time-code style — letter-spaced and centred for six digits of a
  two-factor code — which made a `docker run` line unusable. It is a
  selectable, copyable box.
- **[Adding a proxy frontend](docs/FRONTENDS.md)** has its own page,
  with a diagram of what happens, what the machine needs, and what
  every refusal means. The release procedure moved out of the
  installation guide to [MAINTAINING.md](docs/MAINTAINING.md), where
  it is not in the way of people installing this.


The first public release. v0.5.4 was tagged a few minutes earlier and
its images were built before a link-local guard landed, so it is
withdrawn rather than left as the thing people install.

### Fixed since v0.5.4

- **Enrolment refuses link-local addresses.** The control plane
  fetches the agent address an operator types, which made an
  administrator account a way to reach 169.254.169.254 — the cloud
  metadata endpoint. Names are resolved rather than trusted, since a
  hostname pointing at link-local is the obvious way around a check on
  the literal. Private and public addresses still work: a fleet is
  mostly private addresses.


The first public release.

### What it does

- **nginx from distribution packages**, never a rebuilt one, with every
  image built from source in this repository rather than pulled from a
  third party ([ADR-006](docs/adr/0006-stock-nginx-only.md),
  [ADR-012](docs/adr/0012-we-build-every-image-we-ship.md)).
- **Protection per site** from CrowdSec or open-appsec, one engine per
  host, with request bodies genuinely inspected: `auth_request` cannot
  carry a body, so a `mirror` does. The inspection window is a setting
  — 500&nbsp;ms by default, measured.
- **The proxy's own access logs feed CrowdSec** over syslog, and only
  the collections a reverse proxy can actually feed are offered.
- **Let's Encrypt** issuance and renewal, http-01 and DNS-01, with the
  transcript of every attempt kept.
- **Multi-node**: one site across several proxies, each getting only
  what is placed on it, with drift detection naming a hand-edit on any
  node. Frontends are added from the Fleet screen with an enrolment
  token: the new machine generates its own key, has a certificate
  signed, and starts — nothing secret passes through the browser.
- **An update badge** in the status bar when a newer release exists,
  with every changelog between the installed version and the newest,
  and the commands to take it.
- **Secrets sealed at rest** with AES-256-GCM, keyed from
  `DATA_ENCRYPTION_KEY`, which the shipped compose file requires.
- **One command to install, the same command to upgrade.**

### Known limits

- A reload opens a brief window where requests pass uninspected
  ([ADR-011](docs/adr/0011-reload-opens-a-waf-gap.md)).
- Key rotation for sealed values is not implemented; changing the key
  means re-sealing by hand.
- The control plane connects *in* to each frontend on 9443, so a
  frontend behind NAT cannot yet join a fleet. Reversing that is
  [ADR-013](docs/adr/0013-shared-waf-profiles-and-dial-out-agents.md),
  accepted and unbuilt.
- Log-based banning is verified as far as bucket-filling. The threshold
  crossing needs a public address, which a private lab cannot provide.

### Verification

205 regression checks against a real proxy, a real agent and a real
public HTTPS endpoint. Four sections are skipped and each prints what
it needs. Endpoint and environment references are generated from the
source: 209 routes, 67 variables.

### Not in this release

An earlier design activated a change and then attacked the proxy to
prove it was still blocking, rolling the change back when the attack
got through. It was removed before publication: an apply that undoes
itself, for a check nobody asked for at that moment, is a surprise in
the worst possible place. The measurement that motivated it is kept in
ADR-011.
