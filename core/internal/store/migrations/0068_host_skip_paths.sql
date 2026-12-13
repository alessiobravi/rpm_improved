-- Paths on one host that skip the reputation check.
--
-- Coarser than an exemption and deliberately so: an exemption stops
-- ONE rule firing, this stops the IP check happening at all. It exists
-- for the cases an exemption cannot reach -- a health endpoint a
-- monitoring service hits from an address that collects bans earned by
-- other people's traffic, say.
--
-- Per host, because the NPM stack's equivalent was not. Its
-- EXCLUDE_LOCATION matched on the URI alone, so excluding /api/page/
-- would have disabled protection on that path across every site.
ALTER TABLE proxy_host
    ADD COLUMN IF NOT EXISTS cs_skip_paths TEXT[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN proxy_host.cs_skip_paths IS
    'Path prefixes on this host where the CrowdSec IP check is skipped. Coarser than an exemption.';
