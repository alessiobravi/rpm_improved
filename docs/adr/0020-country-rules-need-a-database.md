# ADR-020 — CrowdSec cannot carry country rules; the GeoIP database stays

**Status:** accepted · 2026-11-25

## The question

The panel tells an operator to upload a GeoIP database before country
rules take effect. CrowdSec is already in the stack and knows about
countries — could it enforce them instead?

## Measured, on our own lab

`cscli decisions add --scope Country --value IT` is **accepted**, and
`cscli decisions list` shows it. That is as far as it goes.

The LAPI's decision stream does not send it. Default query, against a
LAPI holding that decision and 14,951 others:

```
default                scopes: {Ip: 14951, Range: 1}   country present: false
?scopes=ip,range,country  scopes: {Ip: 14951, Range: 1, Country: 1}
```

A bouncer must ask for the scope by name, and even then it receives a
country *code*, not an address range. To act on it the bouncer would
have to resolve the client address to a country — which is the GeoIP
lookup the rule was trying to avoid.

CrowdSec's own documentation lists `ip`, `range` and `username` as the
scopes for `cscli decisions add`. Country is not among them.

## Decision

Country rules keep the nginx `geoip2` module and a database. The guard
stands: with no database loaded the rule is left out of the render,
because `geoip2` with a missing database refuses to load and takes the
whole fleet's nginx with it.

Range decisions are unaffected — they arrive in the default stream and
are expanded as before. Verified above.

## What this did turn up

**Our bouncer ignored `scope` entirely.** Every decision was stored
under its own value as though it were an address, so a Country decision
would have become the key `"IT"` — matching no client, counted as
added, enforcing nothing, silently. It cannot be reached today because
the LAPI filters that scope out before we see it, but the code was
wrong and is now explicit: ip and range are stored, anything else is
counted and named in the log at **warn**.

The first version of that message logged at `info`, and `error_log`
runs at `warn` — an invisible warning about an invisible problem.

## Still open

CrowdSec's container already holds `GeoLite2-City.mmdb` (63 MB) and
`GeoLite2-ASN.mmdb`, downloaded by its `geoip-enrich` parser. A
database the deployment already has, while the panel asks the operator
to find one. Reusing it is a licensing question before it is a
technical one — MaxMind's terms govern the file, and this project ships
only what it may redistribute — so it is recorded here rather than
done. See `M17-1`.
