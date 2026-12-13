-- Health results, kept rather than recomputed on every page load.
--
-- Checking a few hundred backends takes seconds and makes outbound requests;
-- doing that whenever someone opens a screen would turn the panel into a
-- load generator pointed at the customer's own infrastructure.
CREATE TABLE host_health (
    proxy_host_id BIGINT PRIMARY KEY REFERENCES proxy_host(id) ON DELETE CASCADE,

    backend_ok      BOOLEAN,
    backend_status  INT,
    backend_ms      BIGINT,
    backend_detail  TEXT NOT NULL DEFAULT '',
    backend_at      TIMESTAMPTZ,

    dns_state   TEXT NOT NULL DEFAULT '',
    dns_detail  TEXT NOT NULL DEFAULT '',
    dns_resolved TEXT[] NOT NULL DEFAULT '{}',
    dns_at      TIMESTAMPTZ
);

-- The addresses a visitor reaches this fleet on. Not discoverable from
-- inside: a proxy sees its container address, not the one in DNS.
ALTER TABLE node ADD COLUMN public_addresses TEXT[] NOT NULL DEFAULT '{}';
