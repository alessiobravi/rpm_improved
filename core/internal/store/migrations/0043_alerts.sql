-- Where alerts go, and how they get there.
--
-- The mail relay was environment-only, so changing it meant editing a
-- compose file and restarting — which is not a setting, it is a
-- deployment. It lives here now.
--
-- The password is stored as given. That is not an oversight: the ACME
-- account key and every uploaded certificate private key already sit
-- in this database in the clear, so the database IS the trust
-- boundary, and encrypting one column with a key held beside it would
-- buy nothing while implying otherwise. It is never returned to a
-- browser, which is the part that does matter.
CREATE TABLE IF NOT EXISTS smtp_settings (
    tenant_id   BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    host        TEXT    NOT NULL DEFAULT '',
    port        INT     NOT NULL DEFAULT 587,
    username    TEXT    NOT NULL DEFAULT '',
    -- Never returned to a browser. See the note above on why it is
    -- not encrypted here.
    password    TEXT    NOT NULL DEFAULT '',
    from_addr   TEXT    NOT NULL DEFAULT '',
    -- 'starttls' upgrades a plaintext connection (587); 'implicit' is TLS
    -- from the first byte (465); 'none' is for a relay on localhost.
    security    TEXT    NOT NULL DEFAULT 'starttls'
                CHECK (security IN ('starttls','implicit','none')),
    skip_verify BOOLEAN NOT NULL DEFAULT FALSE,
    helo        TEXT    NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT smtp_port_sane CHECK (port BETWEEN 1 AND 65535)
);

-- Telegram joins webhook and email as somewhere an alert can go.
ALTER TABLE notification_target DROP CONSTRAINT IF EXISTS notification_target_kind_check;
ALTER TABLE notification_target ADD CONSTRAINT notification_target_kind_check
    CHECK (kind IN ('webhook','email','telegram'));
