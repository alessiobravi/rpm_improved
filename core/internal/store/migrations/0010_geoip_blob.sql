-- The GeoIP database itself, held centrally and distributed to every proxy.
--
-- Stored in the database rather than on the control plane's disk so a fleet
-- stays consistent after that container is replaced, and so a new proxy picks
-- up the same data without a separate provisioning step.
--
-- A country-level database is a few megabytes. A city-level one is far larger
-- and is not what the country rules need.
CREATE TABLE geoip_database (
    tenant_id  BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    filename   TEXT   NOT NULL,
    body       BYTEA  NOT NULL,
    sha256     TEXT   NOT NULL,
    size_bytes BIGINT NOT NULL,
    build_epoch BIGINT,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
