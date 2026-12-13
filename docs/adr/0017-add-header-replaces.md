# ADR-017: a location that sets one header discards them all

**Status:** accepted

## Status
Accepted, 2026-11-25.

## Context

Session affinity needed `add_header Set-Cookie` inside `location /`.

nginx's `add_header` does not add to the headers from the enclosing
`server` block. **A location that sets any header inherits none of
them.** This is documented upstream and is still the single most
surprising thing about nginx's header handling.

So adding one cookie silently removed every server-level header from
every normal response — including `Strict-Transport-Security`.

It was invisible in review. The directive that broke it is in a different
part of the file from the ones it broke, nothing errors, `nginx -t`
passes, and the configuration reads correctly in both places. It was
found by looking at the headers of a live HTTPS response on a real
public name, after the feature was already committed.

That is the part worth recording: **a security header can be deleted by a
change that looks unrelated, and nothing in the toolchain says a word.**

## Decision

Any location that sets a header re-emits the full inherited set.

The alternative — never setting a header in a location — is not
available: the affinity cookie has to be set where the response is
produced, and the error-page locations deliberately carry their own
`Cache-Control` and `X-Request-ID`.

## Consequences

The headers are now written twice, which looks redundant and is not. A
comment at the duplication says why, because the obvious "cleanup" is to
delete it and that would silently remove HSTS again.

A regression check belongs here and does not exist yet: nothing asserts
that a live response carries HSTS. `scripts/regress.sh` tests through a
real proxy and is the right place for it.
