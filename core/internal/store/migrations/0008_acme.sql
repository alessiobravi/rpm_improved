-- ACME issuance and renewal.
--
-- The account key is the identity a CA knows you by. Losing it means losing
-- the ability to revoke what it issued, so it is stored once and reused rather
-- than regenerated per order.
CREATE TABLE acme_account (
    id           BIGSERIAL PRIMARY KEY,
    tenant_id    BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    directory    TEXT NOT NULL,
    email        TEXT NOT NULL DEFAULT '',
    account_url  TEXT NOT NULL DEFAULT '',
    -- PLAINTEXT. This said it was encrypted with DATA_ENCRYPTION_KEY;
    -- nothing ever read that variable and no code encrypted this. See
    -- the open finding in docs/SECURITY.md: use encryption at rest
    -- underneath PostgreSQL until that changes.
    key_pem      TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, directory, email)
);

-- Tokens live centrally so any proxy can answer for any domain. Short-lived:
-- an order that stalls leaves a token that must not stay answerable forever.
CREATE TABLE acme_challenge (
    token      TEXT PRIMARY KEY,
    keyauth    TEXT NOT NULL,
    domain     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX acme_challenge_expiry ON acme_challenge (expires_at);

-- Every attempt is kept, successful or not. "Why did this not renew?" is
-- unanswerable without the transcript, and that question always comes up
-- after the certificate has already expired.
CREATE TABLE acme_attempt (
    id             BIGSERIAL PRIMARY KEY,
    certificate_id BIGINT NOT NULL REFERENCES certificate(id) ON DELETE CASCADE,
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    ok             BOOLEAN NOT NULL DEFAULT false,
    staging        BOOLEAN NOT NULL DEFAULT false,
    error          TEXT NOT NULL DEFAULT '',
    transcript     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX acme_attempt_cert ON acme_attempt (certificate_id, started_at DESC);

ALTER TABLE certificate ADD COLUMN renew_after TIMESTAMPTZ;
ALTER TABLE certificate ADD COLUMN auto_renew  BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE certificate ADD COLUMN attempts    INT NOT NULL DEFAULT 0;
