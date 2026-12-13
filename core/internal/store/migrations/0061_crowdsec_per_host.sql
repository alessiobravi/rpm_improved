-- Let a site opt out of reputation checking.
--
-- CrowdSec was all or nothing for the whole fleet, which is the wrong
-- granularity for the case that actually comes up: one internal site,
-- or one behind a CDN whose egress addresses collect bans earned by
-- somebody else's traffic. Turning it off fleet-wide to rescue one
-- host is how the other forty stop being protected.
--
-- Default true, so an existing installation behaves exactly as it did
-- and the global switch still decides whether any of this runs at all.
ALTER TABLE proxy_host
    ADD COLUMN crowdsec_enabled BOOLEAN NOT NULL DEFAULT true;
