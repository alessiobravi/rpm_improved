-- Allow the sticky balance method.
--
-- The constraint still listed the original four, so "sticky" was refused
-- by the database after passing application validation. Caught at the
-- right layer -- a constraint that disagrees with the code is better than
-- a column that accepts anything -- but the two have to be updated
-- together.
--
-- "hash" is dropped from the permitted set at the same time: it needs a
-- key to hash on, the template never emitted it, and a host set to hash
-- silently received round robin.
ALTER TABLE upstream DROP CONSTRAINT IF EXISTS upstream_balance_method_check;
UPDATE upstream SET balance_method = 'round_robin' WHERE balance_method = 'hash';
ALTER TABLE upstream ADD CONSTRAINT upstream_balance_method_check
    CHECK (balance_method IN ('round_robin','least_conn','ip_hash','sticky'));
