-- Saved views: a named filter on a screen.
--
-- Per user, not per tenant. A view is how one person likes to look at the
-- system, and a shared list fills with other people's half-finished
-- filters. Sharing can be added later if anyone asks; unsharing something
-- already shared cannot.
CREATE TABLE saved_view (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    user_id    BIGINT NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    screen     TEXT   NOT NULL,
    name       TEXT   NOT NULL,
    query      JSONB  NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- One name per screen per person, so saving twice updates rather than
-- quietly creating a second view with the same label.
CREATE UNIQUE INDEX saved_view_name ON saved_view (user_id, screen, lower(name));
