-- Where someone has arranged the request diagram for a site.
--
-- The arrangement was kept in the browser's local storage, which made
-- it one person's view on one machine: a colleague opening the same
-- site saw the default, and the same person on a second machine saw
-- the default again. On a fleet several people look after, an
-- arrangement that says "this is how we read this site" belongs with
-- the site rather than with whoever last dragged it.
--
-- It is presentation, not configuration. Nothing here changes how a
-- request is served, it is deliberately left out of the rendered
-- config and out of revisions, and losing the row costs only the
-- arrangement — which the diagram computes from scratch anyway.
CREATE TABLE IF NOT EXISTS flow_layout (
  -- The host carries the tenant, and the cascade below means a
  -- deleted host takes its arrangement with it.
  proxy_host_id BIGINT PRIMARY KEY
                REFERENCES proxy_host(id) ON DELETE CASCADE,
  -- { "<node id>": [x, y] }, in the diagram's own coordinates.
  nodes         JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by    TEXT NOT NULL DEFAULT ''
);
