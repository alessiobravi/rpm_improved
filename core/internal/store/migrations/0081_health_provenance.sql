-- An uptime number should say where it came from.
--
-- The checker runs in the control plane, which sits on the control and
-- management networks and NOT on the edge network where a proxied
-- backend usually lives. So for any backend only the proxy can see it
-- has been answering "can I reach this?" and recording the answer as
-- "is this site up?". On this lab that was one host of two: 554 checks,
-- 554 failures, an outage open for eighteen hours, while the site
-- served 200 to everyone the whole time.
--
-- That number reaches the public status page, so the fault is not only
-- a wrong tile in the panel. A status page is a statement to customers,
-- and it was being driven by a signal that does not measure what it
-- claims. The dangerous direction is the other one: a checker standing
-- somewhere a visitor never stands can report UP while a site is down.
--
-- Three columns, so a sample carries its provenance:
--
--   source  'active'  a probe, which answers "could I connect just then"
--           'passive' what real requests actually did, which is the truth
--   node    which proxy observed it, because a fleet where one node can
--           reach a backend and another cannot is a real failure and
--           averaging it into one verdict hides exactly that
--   known   false when nothing could judge it from where it stood. NOT
--           the same as down, and never shown as down: an outage means
--           the site is down, not that the control plane is blind.
ALTER TABLE host_uptime_daily
  ADD COLUMN IF NOT EXISTS passive_samples  bigint NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS passive_failures bigint NOT NULL DEFAULT 0;

ALTER TABLE host_outage
  ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'active',
  ADD COLUMN IF NOT EXISTS node   text NOT NULL DEFAULT '';

ALTER TABLE backend_health
  ADD COLUMN IF NOT EXISTS known boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS source text   NOT NULL DEFAULT 'active';

-- The outage opened by a checker that could not see the backend is not
-- evidence of anything. Closing rather than deleting: the window is
-- real history, it was simply never a statement about the site.
UPDATE host_outage o
   SET ended_at = coalesce(ended_at, now()),
       detail   = CASE WHEN detail = '' THEN 'closed: the checker could not see this backend'
                       ELSE detail || ' (closed: the checker could not see this backend)' END
 WHERE ended_at IS NULL
   AND EXISTS (
       SELECT 1 FROM backend_health b
         JOIN upstream_server v ON v.id = b.upstream_server_id
         JOIN upstream u        ON u.id = v.upstream_id
        WHERE u.id = (SELECT upstream_id FROM proxy_host WHERE id = o.proxy_host_id)
          AND b.detail = 'that hostname does not resolve');
