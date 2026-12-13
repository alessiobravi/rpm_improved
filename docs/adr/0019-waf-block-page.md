# ADR-019 — Replacing the attachment's block page with a filter pair

**Status:** accepted · 2026-11-25

## The problem

Every refusal nginx itself makes — reputation, country, maintenance, an
access rule — goes through `error_page` and gets the styled page with a
reference anyone can quote.

A WAF block did not. The open-appsec attachment finalises the request
inside its own nginx module and writes a 274 KB vendor page, so
`error_page` never sees it. The policy asks for
`mode: response-code-only`; the attachment sends the page regardless.
That was recorded as "needs the vendor to cooperate".

## What was actually true

The attachment ignores the policy for the body, but it writes that body
through **nginx's ordinary output chain**. Anything in that chain can
replace it. Tested directly before building anything: a throwaway
`js_body_filter` returning a marker string produced a 403 carrying the
marker instead of the vendor page.

## The decision

Two njs filters on `location /`, loaded only when a host is actually
inspected:

- `js_header_filter` — on a 403 carrying `X-Event-ID` (which only the
  attachment sets), build the page, set `Content-Length` to its byte
  length, set `Cache-Control: no-store`.
- `js_body_filter` — swallow the vendor page and send ours on the last
  buffer.

## Why both

A body filter alone leaves the original `Content-Length` in the
headers: **274,179 announced, 1,514 delivered**. Measured, curl
reported a transfer error and a stricter client would wait for bytes
that never arrive. The header filter exists so the two always agree,
and the suite asserts they do.

## Constraints worth keeping

The page is **ASCII only**. `Content-Length` counts bytes and
`String.length` counts characters; a curly quote pasted into the markup
would silently desynchronise them and produce exactly the malformed
response this design exists to avoid.

The filters act only on a 403 that carries `X-Event-ID`. The 403s nginx
already handles are our page with their own reference, and rewriting
those would replace a correct page with a less specific one.

## Measured

```
before:  274179 bytes, vendor page, Content-Length correct
after:     1514 bytes, our page,    Content-Length correct
           403 preserved · X-Event-ID preserved · no-store added
           normal traffic unchanged (200, 243 bytes)
```
