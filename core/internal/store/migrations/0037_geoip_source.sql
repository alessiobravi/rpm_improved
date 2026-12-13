-- Where the GeoIP database comes from, so it can refresh itself.
--
-- A country rule is only as good as the database behind it, and a
-- MaxMind database goes stale: they publish twice a week, and an
-- address that changed hands six months ago is resolved to whoever
-- held it then. Uploading one by hand means it is current on the day
-- it was uploaded and never again.
--
-- The licence key is the operator's own MaxMind credential. It is
-- stored and never returned, the same way DNS provider credentials
-- are, and downloads happen under their account — nothing about the
-- database is redistributed by us.

CREATE TABLE IF NOT EXISTS geoip_source (
    tenant_id     BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    edition       TEXT   NOT NULL DEFAULT 'GeoLite2-Country'
                  CHECK (edition IN ('GeoLite2-Country','GeoLite2-City')),
    account_id    TEXT   NOT NULL DEFAULT '',
    licence_key   TEXT   NOT NULL DEFAULT '',
    auto_refresh  BOOLEAN NOT NULL DEFAULT FALSE,
    -- Twice-weekly publication means a weekly check is enough and a
    -- daily one is just load on their servers.
    every_hours   INT    NOT NULL DEFAULT 168 CHECK (every_hours BETWEEN 24 AND 720),
    last_try_at   TIMESTAMPTZ,
    last_ok_at    TIMESTAMPTZ,
    last_error    TEXT   NOT NULL DEFAULT ''
);
