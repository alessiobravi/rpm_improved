-- A one-time token that lets a new frontend fetch its own certificate.
--
-- The wizard previously issued the private key here and showed it in
-- the browser. That works, and it is far better than the nothing that
-- preceded it, but the key travels through a screen, a clipboard and
-- whatever is between them.
--
-- With a token the frontend generates its own key, never sends it
-- anywhere, and asks to have a certificate signing request signed. The
-- token proves the request was invited; the key stays on the machine
-- that will use it.
--
-- Only the hash is stored. A token readable from the database would be
-- a credential sitting in every backup.
CREATE TABLE IF NOT EXISTS enrolment_token (
  id          BIGSERIAL PRIMARY KEY,
  tenant_id   BIGINT      NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
  token_sha   TEXT        NOT NULL UNIQUE,
  node_name   TEXT        NOT NULL,
  agent_url   TEXT        NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Short on purpose: it is meant to be used in the next few minutes,
  -- on a machine somebody is sitting in front of.
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS enrolment_token_tenant ON enrolment_token (tenant_id, expires_at);
