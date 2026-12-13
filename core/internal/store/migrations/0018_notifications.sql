-- Where to send things, and what has already been sent.
--
-- The sent table exists so an alert fires once per threshold rather than on
-- every scheduler tick. An alerting system that repeats itself every five
-- minutes gets muted, and a muted alert is worse than none because everyone
-- believes it is still working.
CREATE TABLE notification_target (
    id        BIGSERIAL PRIMARY KEY,
    tenant_id BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('webhook','email')),
    -- A URL for a webhook, an address for email.
    target    TEXT NOT NULL,
    -- Optional shared secret, sent as a header so the receiver can verify
    -- the call came from us.
    secret    TEXT NOT NULL DEFAULT '',
    enabled   BOOLEAN NOT NULL DEFAULT true,
    -- Which events this target wants. Empty means all of them.
    events    TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_ok_at   TIMESTAMPTZ,
    last_error   TEXT NOT NULL DEFAULT '',
    last_error_at TIMESTAMPTZ,
    UNIQUE (tenant_id, name)
);

CREATE TABLE notification_sent (
    tenant_id BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    -- A stable identity for "this thing, at this threshold".
    dedupe_key TEXT NOT NULL,
    sent_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, dedupe_key)
);
CREATE INDEX notification_sent_age ON notification_sent (sent_at);
