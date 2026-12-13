# ADR-001 — New repository, not a fork of NginxProxyManager

**Status:** accepted · 2026-11-23

## Context
NPM with open-appsec broke on upgrade to 2.17.1. A fork is the obvious shortcut.

## Decision
Start a new repository. Transplant four specific assets from NPM (MIT, with NOTICE): the nginx
config templates, the DNS-01 provider catalogue, the schema concepts, and an importer for a live
NPM database.

## Rationale
A fork inherits a rebuilt nginx data plane, the single-container coupling and a Backbone/jQuery UI —
precisely what the project exists to escape — plus a permanent rebase burden against a project
mid-rewrite toward v3. The parts of NPM worth having are not the parts a fork gives cheaply.

## Consequences
We write the control plane and interface ourselves. We keep a NOTICE file and attribute the
transplanted code. Migration from NPM becomes a feature rather than a side effect.
