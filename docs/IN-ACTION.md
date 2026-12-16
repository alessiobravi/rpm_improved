# RPM Improved, in action

A reverse proxy manager that reports what is actually on each proxy rather than assuming it.
Every screen below is the real panel against a running fleet.

Each screenshot comes in two versions and GitHub picks the one that matches
your theme. Host names use the ranges [RFC 2606][r1] and [RFC 5737][r2]
reserve for documentation, so nothing here collides with anybody's real
domain or network.

[r1]: https://www.rfc-editor.org/rfc/rfc2606
[r2]: https://www.rfc-editor.org/rfc/rfc5737

---

## Traffic, moving

The request path, animated. A request's colour changes as it passes each
check, so the picture shows **what is still unproven at every point on the
path** rather than only where the stages are. One loop is 2.8 seconds, which
is exactly one turn of the animation in the panel.

![The request path, animated](images/dark-flow-animated.png#gh-dark-mode-only)
![The request path, animated](images/light-flow-animated.png#gh-light-mode-only)

---

## One screen that is quiet when nothing is wrong

*What needs attention*

The dashboard answers a single question — **what is wrong across the fleet right now** — and shows nothing else. Every count is a filter you can press, because a number you cannot act on is decoration.

![One screen that is quiet when nothing is wrong](images/dark-dashboard.png#gh-dark-mode-only)
![One screen that is quiet when nothing is wrong](images/light-dashboard.png#gh-light-mode-only)
- **Protection at a glance** — How many sites block, detect, or inspect nothing at all, in the same words the site list uses.
- **Thirty days of traffic** — Requests, attacks refused against attacks merely recorded, and uptime.
- **Reliability that can show a bad day** — The axis starts at 99%, and says so, because an uptime chart drawn from zero is a flat line.

---

## Every site, and whether it is actually all right

*Proxy hosts*

One row per site: whether it is protected, whether its backend answers, whether its name resolves to these proxies, whether its certificate is near expiry. The chip carries the row's state, so a problem is visible before you read a word.

![Every site, and whether it is actually all right](images/dark-hosts.png#gh-dark-mode-only)
![Every site, and whether it is actually all right](images/light-hosts.png#gh-light-mode-only)
- **Four independent checks** — Protection, backend, DNS and TLS are measured separately — a site can be healthy and unprotected.
- **Filters, not counters** — Every chip above the table narrows the list to the sites it counts.
- **Attacks per site** — Counted over 24 hours, so a site under pressure stands out from one that is merely configured.

---

## How a request actually reaches a site

*Request path*

Drawn from the same data that renders the nginx configuration, so it cannot drift from what the proxies are doing. Read left to right: the internet, the proxies answering for this name, each stage in the order it applies, and where the request ends.

![How a request actually reaches a site](images/dark-flow-routes.png#gh-dark-mode-only)
![How a request actually reaches a site](images/light-flow-routes.png#gh-light-mode-only)
- **Traffic is coloured by how far it got** — Blue before anything has looked at it, red while nothing has filtered it, green once it has passed every check.
- **Refusals hang below their stage** — A stage that can turn a request away shows what it answers.
- **Learning hangs above** — A violet brain while the engine is still building a model, because nothing is refused and nothing is delayed.
- **Draggable, and the layout is kept** — A diagram someone arranged to explain a host stays arranged for whoever opens it next.

---

## Several backends, and how traffic divides

*Load balancing*

Weights, backup servers and the balancing method are part of the picture rather than a field in a form. The same diagram shows a one-backend site and a pool.

![Several backends, and how traffic divides](images/dark-flow-roundrobin.png#gh-dark-mode-only)
![Several backends, and how traffic divides](images/light-flow-roundrobin.png#gh-light-mode-only)
- **Round robin, least connections, IP hash** — Chosen per site, shown on the row and in the diagram.
- **Weights and backups** — A backend's share and whether it only takes over are drawn, not described.

---

## One name, one backend

*A simple site*

Most sites are this. The same diagram, with the stages that are not configured folded into a single **+** that offers what could go there.

![One name, one backend](images/dark-flow-simple.png#gh-dark-mode-only)
![One name, one backend](images/light-flow-simple.png#gh-light-mode-only)
- **Nothing is hidden by being simple** — The stages still read left to right, so adding one later is obvious.
- **The + turns red** — When what it hides includes a site nothing inspects.

---

## The numbers that cut across sites

*Statistics*

Which backend is slowest and how many sites it would take with it, which certificate is oldest, whether the cache is earning its memory.

![The numbers that cut across sites](images/dark-statistics.png#gh-dark-mode-only)
![The numbers that cut across sites](images/light-statistics.png#gh-light-mode-only)
- **Per site, per backend, per certificate** — Four tables over the same window.
- **Cache hit ratios** — With the raw hits and misses beside them, so a ratio from twelve requests is not mistaken for a trend.
- **It says when it has nothing** — A column with no data says so instead of showing a dash.

---

## What was tried, and what happened to it

*Attacks*

Every attack the WAF saw, searchable by the reference a blocked visitor is shown. The payload is kept as it arrived.

![What was tried, and what happened to it](images/dark-attacks.png#gh-dark-mode-only)
![What was tried, and what happened to it](images/light-attacks.png#gh-light-mode-only)
- **Refused against recorded** — A site in detect mode is writing attacks down and passing them to the backend — a distinction that matters more than the total.
- **Build an exception from the event** — Most false positives are found here, and the exception is built from the evidence rather than typed from memory.

---

## Where it is coming from

*Attack map*

Attacks placed by the address they came from, with the feed underneath. Anything that cannot be placed is counted rather than quietly dropped.

![Where it is coming from](images/dark-live.png#gh-dark-mode-only)
![Where it is coming from](images/light-live.png#gh-light-mode-only)
- **Grouped per source** — One country lookup per scanner, not one per request it sent.
- **Refused and recorded kept apart** — The headline separates them, because a large number of recorded attacks is not protection.

- **It keeps up on its own** — The map and the attack list refresh every five seconds
  while you watch, with a button to stop them if you would rather they held still.
- **Click any address** — A panel opens with what this installation has seen from it
  beside the registry record: owner, netblock, AS and where to report abuse. It asks
  the registries directly rather than a lookup service, so nobody builds a list of the
  addresses you investigate. See [the country database](GEOIP.md) and
  [what leaves](SECURITY.md#what-leaves-the-installation).

---

## Where your own fleet is

The attack map needs to know where "here" is before it can draw a line
to anywhere else. Settings holds one point on Earth for the fleet.

Type a place into the location field and matches appear as you type --
after three characters, a breath behind the keyboard rather than on
every keystroke. Pick one and it becomes the pending value; it is
written by the page's own Save, not by a button inside the card,
because a card that saves itself while the page below it still says
"Save changes" is two different promises about the same screen.

Clearing it goes back to guessing. A latitude without a longitude is
refused rather than half-stored, and a point off the planet is refused
with the number that was wrong.

The lookup is OpenStreetMap's Nominatim -- the second request in this
product to a server you do not run, and it follows the same rules as
the first. It happens only when somebody types, it sends only the place
name they typed, and `RPM_GEOCODER=off` removes it entirely. A place
name is your own site; it is not traffic, host or fleet data. Nominatim
asks for no more than a request a second, and nothing here retries on a
timer, so a lookup that times out stays timed out until somebody types
again. Coordinates can always be entered by hand instead.


## Protection as named policy, not per-host switches

*WAF profiles*

At a few hundred hosts, *which of these block high-confidence attacks?* has to be answerable at a glance, and changing a policy has to be one edit instead of hundreds.

![Protection as named policy, not per-host switches](images/dark-waf.png#gh-dark-mode-only)
![Protection as named policy, not per-host switches](images/light-waf.png#gh-light-mode-only)
- **Each profile states its trade** — What it does, and how many sites are on it.
- **Not inspected is a first-class choice** — It states its consequence rather than being an empty field.
- **Overridable per host** — For one noisy application, without moving every site on the profile.

---

## Issuance and renewal, with the transcript

*Certificates*

ACME against Let's Encrypt with a dry run, the full log of every attempt, and renewal that reads the CA's own hint and takes whichever is earlier.

![Issuance and renewal, with the transcript](images/dark-certs.png#gh-dark-mode-only)
![Issuance and renewal, with the transcript](images/light-certs.png#gh-light-mode-only)
- **HTTP-01 and DNS-01** — Including the propagation check that is the difference between DNS-01 working and failing in a way the CA's error does not explain.
- **Client certificates too** — A CA per host, verify required or optional, and the verified subject passed upstream.

---

## Reputation, enforced in the proxy

*CrowdSec*

Decisions are polled into a shared dictionary and checked in njs before the WAF, the cache or the backend. Nothing is written to the host's firewall, which is why a single site can opt out.

![Reputation, enforced in the proxy](images/dark-crowdsec.png#gh-dark-mode-only)
![Reputation, enforced in the proxy](images/light-crowdsec.png#gh-light-mode-only)
- **Our own remediation** — About 190 lines of njs rather than the official Lua bouncer and three vendored libraries.
- **Switchable per site** — For a site behind a CDN whose egress addresses collect other people's bans.

---

## Proxies, and the agents reporting for them

*Fleet*

A node reports what is actually on its disk, and a hand-edit is caught and named. An unbound agent lists the sites it has reported on and which proxies serve all of them.

![Proxies, and the agents reporting for them](images/dark-fleet.png#gh-dark-mode-only)
![Proxies, and the agents reporting for them](images/light-fleet.png#gh-light-mode-only)
- **Enforcement is probed, not assumed** — A node can be reachable, healthy, configured correctly and not inspecting anything — the panel says so.
- **Drift detection** — What the database intends against what the node reports.

---

## Outage windows, and an optional public page

*Uptime*

A day nobody sampled is left out rather than drawn as 100% — the most flattering lie a reliability chart can tell.

![Outage windows, and an optional public page](images/dark-uptime.png#gh-dark-mode-only)
![Outage windows, and an optional public page](images/light-uptime.png#gh-light-mode-only)
- **Per site history** — With the windows a site was down, not just a percentage.
- **Opt-in status page** — Published per site, off by default.

---

## Everything the panel holds, encrypted

*Backups*

Hosts, certificates and their private keys, access lists, profiles and history — scheduled or on demand.

![Everything the panel holds, encrypted](images/dark-backups.png#gh-dark-mode-only)
![Everything the panel holds, encrypted](images/light-backups.png#gh-light-mode-only)
- **Encrypted with your key** — The dump is useless without it, which is the point.
- **Restore is a deliberate act** — Never automatic, and it says what it will overwrite first.

---

## Reading further

These screens show the product working. Two things worth reading next,
because they describe decisions rather than surfaces:

- **[docs/PROTECTION.md](PROTECTION.md)** — what inspects a request, how a
  site is switched between inspectors, and what each one can and cannot
  see. The inspection window, skip paths against rule exemptions, and how
  the proxy's logs reach CrowdSec.
- **[docs/SECURITY.md](SECURITY.md)** — what is stored, what leaves the
  installation, how each part behaves today and where it is heading.

**The inspection window is a setting.** The attachment allows a set time
for a verdict and then serves the request, trading coverage for latency.
500&nbsp;ms is the default here, measured: the attachment's own 50&nbsp;ms
had 9 of 30 back-to-back attacks served before inspection finished on a
two-core proxy, while at the paced rate all 40 were inspected. Tune it in
**Settings → Inspection window** to your own hardware.

**About the data in these screenshots.** This is a demonstration
installation, so the traffic, site names and history are sample data. The
behaviour, the layout and every state shown are the real product.
