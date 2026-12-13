-- Authentication: sessions, TOTP and passkeys.
--
-- Until now the panel was protected only by a source-address firewall rule.
-- That is a perimeter, not authentication, and it fails the moment the panel is
-- reachable from anywhere else.

ALTER TABLE app_user
    ADD COLUMN totp_enrolled   BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN must_change_pw  BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN failed_logins   INT NOT NULL DEFAULT 0,
    ADD COLUMN locked_until    TIMESTAMPTZ,
    ADD COLUMN last_login_at   TIMESTAMPTZ,
    ADD COLUMN last_login_ip   TEXT NOT NULL DEFAULT '';

-- Sessions store only a HASH of the token. A database dump must not hand the
-- reader a set of working sessions.
CREATE TABLE user_session (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    token_hash   BYTEA NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    -- A session that has not cleared the second factor can read nothing.
    mfa_done     BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX user_session_user_idx    ON user_session(user_id);
CREATE INDEX user_session_expires_idx ON user_session(expires_at);

-- WebAuthn credentials. Public keys only; nothing here is a secret, which is
-- the entire point of passkeys over shared secrets.
CREATE TABLE webauthn_credential (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key    BYTEA NOT NULL,
    attestation   TEXT NOT NULL DEFAULT '',
    aaguid        BYTEA,
    -- Replay defence: an authenticator's counter must never go backwards.
    sign_count    BIGINT NOT NULL DEFAULT 0,
    clone_warning BOOLEAN NOT NULL DEFAULT false,
    name          TEXT NOT NULL DEFAULT 'passkey',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ
);
CREATE INDEX webauthn_credential_user_idx ON webauthn_credential(user_id);

-- Short-lived challenges for registration and login ceremonies.
CREATE TABLE webauthn_session (
    id         BIGSERIAL PRIMARY KEY,
    key        TEXT NOT NULL UNIQUE,
    user_id    BIGINT REFERENCES app_user(id) ON DELETE CASCADE,
    data       JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Login attempts, for lockout and for the audit trail. Failures are recorded
-- with the address even when the account does not exist, because a spray
-- against unknown names is exactly what you want to see.
CREATE TABLE login_attempt (
    id         BIGSERIAL PRIMARY KEY,
    email      TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    ok         BOOLEAN NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX login_attempt_ip_idx    ON login_attempt(ip, created_at DESC);
CREATE INDEX login_attempt_email_idx ON login_attempt(email, created_at DESC);
