# ADR-016: a snippet may not close a block it did not open

**Status:** accepted

## Status
Accepted, 2026-11-25.

## Context

Custom nginx snippets were guarded by a brace COUNT: if `{` and `}` were
equal, the snippet was considered contained.

This body is balanced:

```
} server { listen 9999; location / { return 200 "pwned"; }
```

One close, one open. It ends the `server` block it was rendered into and
begins one of its own — and because the result is still valid nginx, it
also passes `nginx -t`. Both checks agreed it was fine.

Proven in the lab, not argued: saved through `PUT /hosts`, applied, and
nginx listened on port 9999 inside the proxy serving an attacker-chosen
response — ahead of the WAF, the access list, CrowdSec and TLS, none of
which belong to that server block.

A second gap made it worse. `POST /validate-snippet` existed, but it was
the "check with nginx" BUTTON. The save path never called it. A check only
one caller performs is a check an attacker does not call.

## Decision

Balance is not the rule. **Running depth must never go negative**: a
snippet may open and close its own blocks, and may not close one it did
not open. Depth above zero at the end is refused too — it would swallow
whatever follows.

Braces inside quotes, after a backslash, or in a `#` comment are text. A
comment containing `}` is legitimate and must not be refused; a comment
containing `}` followed by a real escape must be.

The checks live in `internal/nginxconf` so that **both** the save path and
the validate endpoint use one implementation. The store calls it in
`HostIn.Validate()`, which every write path already runs.

The node-side `nginx -t` stays, but as the second line, not the first. It
cannot be the only one: the escape it accepts is valid nginx.

## Consequences

Someone with host-write permission can no longer construct a server block.
That was a privilege escalation from operator to "arbitrary listener on
the proxy", and it is the kind of thing that would never have been found
by reading the code — it was found by sending `} server {` at an endpoint
and watching what happened.

Legitimate snippets are unaffected: plain directives, nested `location`
blocks, `if` with a regex, and comments or strings holding a brace were
all tested and all still accepted.
