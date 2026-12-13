-- Who else is in here, and what they are touching.
--
-- Two people editing the same installation could not see each other at
-- all. The first sign that somebody else was working was your own
-- change being overwritten, or a revision appearing that you did not
-- make. Neither is a good way to find out.
--
-- Advisory, never a lock. A lock that can be held by a closed laptop
-- is a lock somebody has to be able to break, and a system that lets
-- you break locks has not really got locks — so this tells you what is
-- happening and leaves the judgement to you.
CREATE TABLE IF NOT EXISTS user_presence (
    user_id      BIGINT PRIMARY KEY REFERENCES app_user(id) ON DELETE CASCADE,
    tenant_id    BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    -- The screen they are on, and the object they have open, if any.
    route        TEXT   NOT NULL DEFAULT '',
    object_kind  TEXT   NOT NULL DEFAULT '',
    object_id    TEXT   NOT NULL DEFAULT '',
    object_label TEXT   NOT NULL DEFAULT '',
    -- True while an editor is actually open, as against merely looking.
    editing      BOOLEAN NOT NULL DEFAULT FALSE,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS user_presence_seen ON user_presence (tenant_id, last_seen_at DESC);
