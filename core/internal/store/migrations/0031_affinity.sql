-- Session affinity, and health for every backend rather than the first.
--
-- "sticky" joins round_robin, least_conn and ip_hash as a balance method.
-- It is cookie affinity in the HAProxy sense: a visitor keeps the backend
-- they started on, across a pool that can change.
--
-- ip_hash was already available and is not the same thing. It keys on the
-- client address, so everyone behind one NAT lands on one backend and a
-- phone moving between wifi and mobile data changes backend mid-checkout.
-- A cookie follows the session rather than the network.
ALTER TABLE upstream ADD COLUMN sticky_cookie TEXT NOT NULL DEFAULT '';
COMMENT ON COLUMN upstream.sticky_cookie IS
  'Empty: the proxy issues its own affinity cookie. Set: hash on this '
  'application cookie instead, so no second cookie is introduced.';

-- Health per backend. The checker only ever probed Servers[0], so a pool
-- of three reported "healthy" while two were dead -- nginx quietly
-- failing requests into them until max_fails tripped, over and over.
CREATE TABLE backend_health (
    upstream_server_id BIGINT PRIMARY KEY
        REFERENCES upstream_server(id) ON DELETE CASCADE,
    ok        BOOLEAN,
    status    INT,
    ms        BIGINT,
    detail    TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ
);
