# The country database

Country rules, the attack map and every per-country view need to turn
an address into a country. That takes a database, and this page is
about where it comes from and how to keep it current.

## It works out of the box

A fresh installation uses **DB-IP's free country edition**. No account,
no licence key, nothing to sign up for.

That is a deliberate change from earlier versions, which defaulted to
MaxMind and so did nothing until somebody had created an account,
accepted a licence agreement, generated a key and pasted it in. Country
rules sat written but unapplied, and the attack map had nothing to
place. A security feature that stays off until a stranger's signup form
has been completed is, for most installations, a security feature that
stays off.

**Upgrading does not change your feed.** An installation already using
MaxMind keeps using MaxMind. The new default only applies to
installations created from that version onward.

## Attribution is a licence condition

DB-IP's free edition is published under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), which
requires crediting DB-IP. The panel states this wherever the source is
shown, and the credit follows whichever database is actually loaded.

This is a condition of the licence, not a courtesy. Shipping the data
while removing the credit would put you in breach. If that is a problem
for your deployment, use MaxMind under its own terms instead — the
choice is yours to make and the agreement is between you and them.

## The feeds

| Feed | Needs | Size | Published |
|---|---|---|---|
| **DB-IP free** (default) | nothing | ~8 MB | monthly, on the 1st |
| **MaxMind GeoLite2** | a free account and a licence key | ~60 MB for City | twice a week |
| **The copy CrowdSec keeps** | CrowdSec running here, with its `geoip-enrich` parser installed | ~60 MB | on CrowdSec's own schedule |
| **A file you upload** | any MaxMind-format `.mmdb` | yours | never, until you replace it |

Size is not a detail. The database travels to every proxy in every
bundle, so the difference between 8 MB and 60 MB is the difference
between an apply of a second and one that takes noticeably longer on a
fleet.

If the CrowdSec row says it cannot be used, it will say why. The usual
reason is that CrowdSec only downloads a GeoIP database once the
`geoip-enrich` parser is installed, and it is not among the parsers
this installation sets up:

```
docker compose exec crowdsec cscli parsers install crowdsecurity/geoip-enrich
docker compose restart crowdsec
```

None of these options redistributes anything. Each reads a database
fetched on your own host by software you run.

## Fetch and Use are different acts

Two buttons on each row, because they answer different questions.

- **Fetch** pulls a copy from that feed and shows you what it holds —
  its size, its build date, what it says about an address you know.
  Nothing about which feed the installation relies on changes.
- **Use** is the commitment. It names the feed, fetches from it, and
  applies it to the proxies. The feed in use is marked in green.

Having only one button meant the only way to see what a feed held was
to adopt it first, and the only way back was to adopt the old one again
and download it a second time.

## Keeping it current

Automatic refresh is on by default for new installations and runs
weekly. Existing installations keep whatever they had set.

Weekly is right for every feed, and none of them is daily:

- DB-IP publishes one file per month, on the 1st, and does not touch it
  again. A refresh that finds the current month's file already stored
  skips the download entirely.
- MaxMind publishes GeoLite2 twice a week.
- CrowdSec's copy is local and refreshed by CrowdSec.

**A copy under a day old is reused rather than fetched again.** MaxMind
rate-limits downloads per licence key, and comparing feeds should not
spend that budget re-downloading a file already on disk. Pressing
**Fetch** is you asking for a download now, and always gets one.

## Where each address is

Once a database is loaded, every attack in the lists carries the
country it came from — flag and name, not only on the map. This is
resolved when the row is served rather than when it was stored, so it
answers for events recorded before the database was loaded.

An address that is not in the database, or a private one, shows no flag
rather than a wrong one.

Clicking any address opens the registry record for it alongside what
this installation has seen from it. See
[Security](SECURITY.md#what-leaves-the-installation) for exactly what
that sends and to whom.
