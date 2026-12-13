-- A trial apply: live now, reverted shortly unless confirmed.
--
-- The dangerous applies are the ones that cut you off from the thing
-- you are configuring — a TLS change, an access list, a country rule.
-- You find out by losing the panel, and then you cannot undo it. A
-- trial puts the change in and takes it out again on its own unless
-- somebody says to keep it, so the failure mode of a mistake is a
-- short outage rather than a locked door.
--
-- In the database, not in memory: a panel that restarts mid-trial must
-- still roll the change back. Memory would make a crash the one way to
-- make a trial permanent, which is exactly backwards.
CREATE TABLE IF NOT EXISTS apply_trial (
    tenant_id   BIGINT PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    revision_id BIGINT NOT NULL,
    -- What to go back to. Null means there was nothing live before, so
    -- the trial cannot be rolled back and is refused up front.
    previous_id BIGINT,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
