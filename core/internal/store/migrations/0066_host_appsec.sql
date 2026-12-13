-- Per-host inband inspection.
--
-- RPM already runs open-appsec inline. Turning CrowdSec's AppSec on for
-- the same host would put two inspection engines on every request:
-- twice the latency, and two places a false positive can come from. A
-- false positive took twenty minutes to diagnose with one engine; with
-- two there would have been no single place to look.
--
-- So this is a choice per host, not an addition. The renderer refuses to
-- emit both, and the panel says which engine a host is using, so
-- "which one refused this?" always has one answer.
ALTER TABLE proxy_host
    ADD COLUMN IF NOT EXISTS cs_appsec_enabled BOOLEAN NOT NULL DEFAULT false;

COMMENT ON COLUMN proxy_host.cs_appsec_enabled IS
    'Ask CrowdSec AppSec about each request. Mutually exclusive with the open-appsec WAF profile.';
