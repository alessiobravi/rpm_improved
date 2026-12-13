# ADR-008 — CrowdSec enforcement in three layers

**Status:** accepted · 2026-11-23

## Context
CrowdSec's nginx remediation is Lua-only (`cs-nginx-bouncer` needs `libnginx-mod-http-lua`; the
alternative is the Lua bouncer). Stock nginx has neither. Detection is unaffected — CrowdSec
parses nginx logs from a shared volume.

## Decision
Rebuild enforcement in three layers, shipped in that order:

- **L3** `cs-firewall-bouncer` (nftables). Official, no code. Blocks before the TLS handshake,
  across every port including stream proxies. Zero per-request latency.
- **L7** `rpm-bouncer`, our Go sidecar on `go-cs-bouncer` behind nginx `auth_request`. Captcha,
  branded ban pages, per-host remediation. Cannot see request bodies — `auth_request` subrequests
  carry headers only.
- **In-band** njs (already present in the official image at 1.0.0) using `r.requestBuffer` and
  `ngx.fetch()`, for CrowdSec AppSec body inspection.

## Conditions on the in-band layer
Off by default, per host, never on the management server block. Fail-open: an njs exception or an
AppSec timeout returns `NGX_DECLINED`, never a 500. Hard millisecond budget. Body size capped by
`client_max_body_size`. Ships only after open-appsec tuning is stable, so a block is unambiguously
attributable to one engine.

## Consequences
Two in-band WAFs: double latency budget and double tuning. Accepted deliberately — they catch
different things. The interface must attribute every block to its engine and allow per-host
enable/disable for each, or tuning becomes guesswork.
