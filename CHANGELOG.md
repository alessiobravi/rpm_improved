# Changelog

Notable changes, newest first. Dates are release dates.

This project follows [semantic versioning](https://semver.org/) loosely
while it is below 1.0: the interface may still change between minor
versions, and anything that does will be said here plainly rather than
left for you to find.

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
