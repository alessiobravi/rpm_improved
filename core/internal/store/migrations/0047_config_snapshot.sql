-- What the configuration looked like when it was last applied.
--
-- Changes are written straight to the database and become "pending"
-- until an apply pushes them out. There was no way back: a change you
-- thought better of had to be undone by hand, field by field, and a
-- half-finished edit across four screens could not be undone at all.
--
-- A revision records only the digest of what was rendered, so it
-- cannot answer "what were the settings before". This can.
CREATE TABLE IF NOT EXISTS config_snapshot (
    tenant_id   BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    revision_id BIGINT,
    taken_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One key per table, each an array of rows. Not a pg_dump: this has
    -- to be restorable inside one transaction with the rest of the
    -- panel still running, and it must never touch anything outside
    -- the configuration — users, tokens, audit and the event history
    -- are deliberately not in here.
    data        JSONB  NOT NULL
);
