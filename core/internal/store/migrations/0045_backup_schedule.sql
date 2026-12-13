-- Unattended backups.
--
-- Backups were create-on-demand from the command line, which means in
-- practice they happen until the week somebody forgets. This is the
-- schedule.
--
-- The passphrase is deliberately NOT here. A backup contains the whole
-- control plane — every certificate key, every credential — so storing
-- the key that opens it in the database it was taken from defeats the
-- point entirely: anyone who gets the archive has the database, and
-- anyone who gets the database has the key. It comes from the
-- environment, and without it the schedule refuses to run and says so.
CREATE TABLE IF NOT EXISTS backup_schedule (
    tenant_id    BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    every_hours  INT     NOT NULL DEFAULT 24,
    -- How many archives to keep. The oldest beyond this are removed
    -- after a new one is written, never before: pruning first would
    -- turn a failed backup into a lost one.
    keep         INT     NOT NULL DEFAULT 7,
    -- Its own volume. /var/lib/rpm belongs to the proxies and the
    -- panel cannot write there; a default that cannot be written is a
    -- schedule that fails on its first run.
    directory    TEXT    NOT NULL DEFAULT '/var/lib/rpm-backups',
    last_run_at  TIMESTAMPTZ,
    last_ok_at   TIMESTAMPTZ,
    last_error   TEXT    NOT NULL DEFAULT '',
    last_bytes   BIGINT  NOT NULL DEFAULT 0,
    CONSTRAINT backup_every_sane CHECK (every_hours BETWEEN 1 AND 720),
    CONSTRAINT backup_keep_sane  CHECK (keep BETWEEN 1 AND 365)
);
