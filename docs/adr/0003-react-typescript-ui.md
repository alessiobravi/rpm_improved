# ADR-003 — React and TypeScript interface, written from scratch

**Status:** accepted · 2026-11-23

## Decision
A new SPA. Mobile-first: cards over tables on narrow screens, switches for booleans, sheets rather
than modals, a command palette, and live updates over server-sent events.

## Rationale
NPM's UI is Backbone.js and jQuery; nothing is salvageable but UX patterns. More importantly the
interface is where the new product lives — WAF policy, tuning review, CrowdSec decisions, config
diff and staged rollout have no home in NPM's interface shape.

## Consequences
The interface is a client of the public API with no private endpoints. If a screen can do it, a
script can do it.
