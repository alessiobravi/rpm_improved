-- Unblock requests.
--
-- Someone blocked by mistake currently has no route back except finding a
-- human. The refusal page already shows an incident id; this lets them
-- quote it and ask, and lets an operator see the request next to the
-- evidence rather than in an email with no context.
--
-- Deliberately NOT self-service unblocking. A request is a request: a
-- human decides. Anything else is an unauthenticated endpoint that removes
-- a security control, which is a worse problem than the one it solves.
CREATE TABLE unblock_request (
    id          BIGSERIAL PRIMARY KEY,
    tenant_id   BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    ip          INET   NOT NULL,
    incident_id TEXT   NOT NULL DEFAULT '',
    contact     TEXT   NOT NULL DEFAULT '',
    reason      TEXT   NOT NULL DEFAULT '',
    state       TEXT   NOT NULL DEFAULT 'open',   -- open | granted | refused
    decided_by  TEXT   NOT NULL DEFAULT '',
    decided_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX unblock_open ON unblock_request (tenant_id, created_at DESC) WHERE state = 'open';

-- One open request per address. Without this, anyone blocked can fill the
-- table by reloading the form, and the queue an operator has to read
-- becomes the denial of service.
CREATE UNIQUE INDEX unblock_one_open ON unblock_request (tenant_id, ip) WHERE state = 'open';
