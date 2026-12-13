-- Allow the "rehearsed" certificate state.
--
-- Third time this shape of mistake has appeared: a new value accepted by
-- the application and refused by a CHECK constraint that still lists the
-- old set. The constraint is right to refuse -- the alternative is a
-- column that accepts anything -- but code and schema have to move
-- together, and "I added a state" is not finished until the constraint
-- knows about it.
--
-- rehearsed: a staging run that SUCCEEDED. It deliberately stores no
-- material, so without a state of its own the row sat at "requested"
-- and a rehearsal that worked looked exactly like a request that hung.
ALTER TABLE certificate DROP CONSTRAINT IF EXISTS certificate_state_check;
ALTER TABLE certificate ADD CONSTRAINT certificate_state_check
    CHECK (state IN ('requested','validating','rehearsed','issued',
                     'deployed','expiring','expired','failed','revoked'));
