# ADR-009 — Upgradeability is a first-class requirement

**Status:** accepted · 2026-11-23

## Context
Users must be able to pull and deploy a patched image the same day upstream ships it. The previous
deployment failed precisely because an upstream integration lagged and there was no way around it.

## Decision
1. **One `RPM_VERSION`** across every image we publish. Upgrading is one variable.
2. **`versions.yaml` is the only place an upstream version is written.** No hand-pinning in
   Dockerfiles.
3. **Automated upstream watch**, daily, opening a PR when nginx, Alpine, the attachment, the agent,
   CrowdSec or Postgres moves. An nginx bump dispatches an attachment rebuild (ADR-007).
4. **A release gate** of nine checks; nothing is tagged `stable` until all pass.
5. **Compatibility contracts**: agent protocol version, bundle schema version, expand/contract
   migrations with one minor version of backward compatibility, and a per-node nginx capability
   matrix so a mixed-version fleet renders correctly mid-upgrade.
6. **Health-gated rolling upgrade** for multi-node, reusing the config rollout machinery.
7. **No Docker socket on the control plane.** The Updates screen generates commands by default; an
   opt-in per-node `rpm-updater` sidecar is the automated alternative.

## Headline metric
**Patch latency** — hours between an upstream nginx security release and a published, gate-passed
`rpm-proxy` image. Target under 24 hours, tracked in CI, printed in every release note.

## Consequences
We carry a build and release pipeline from Phase 0 rather than bolting one on later. That is the
cost of never being stranded again.
