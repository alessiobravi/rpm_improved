# Architecture Decision Records

| # | Decision | Status |
|---|---|---|
| [001](0001-new-repo-not-a-fork.md) | New repository, not a fork of NginxProxyManager | accepted |
| [002](0002-go-control-plane.md) | Go for the control plane | accepted |
| [003](0003-react-typescript-ui.md) | React and TypeScript interface, from scratch | accepted |
| [004](0004-postgresql-only.md) | PostgreSQL only | accepted |
| [005](0005-multi-node-from-day-one.md) | Multi-node from day one | accepted |
| [006](0006-stock-nginx-only.md) | Stock official nginx only | accepted |
| [007](0007-self-build-the-attachment.md) | We compile the open-appsec attachment ourselves | accepted, revised |
| [008](0008-crowdsec-three-layers.md) | CrowdSec enforcement in three layers | accepted |
| [009](0009-upgradeability.md) | Upgradeability is a first-class requirement | accepted |
| [010](0010-policy-schema-v1beta1.md) | Generate v1beta1 policy, always verify it applied | accepted |
| [011](0011-reload-opens-a-waf-gap.md) | Reload opens a WAF gap; health gate verifies enforcement | accepted |
| [012](0012-we-build-every-image-we-ship.md) | We build every image we ship, from packages, on a current base | accepted |
| [013](0013-shared-waf-profiles-and-dial-out-agents.md) | Shared WAF profiles, and agents that dial out | accepted |
| [014](0014-tenancy.md) | One address, one person, one organisation | accepted |
| [015](0015-backup.md) | The backup is encrypted, and it is a CLI command | accepted |
| [016](0016-snippet-escape.md) | A snippet may not close a block it did not open | accepted |
| [017](0017-add-header-replaces.md) | A location that sets one header discards them all | accepted |
| [018](0018-a-path-gets-a-pool.md) | A routed path gets a pool, not a single backend | accepted |
| [019](0019-waf-block-page.md) | Replacing the attachment's block page with a filter pair | accepted |
| [020](0020-country-rules-need-a-database.md) | CrowdSec cannot carry country rules; the GeoIP database stays | accepted |
