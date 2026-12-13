-- Unblock requests: a rate limit, and an expiry.
--
-- The form is unauthenticated and reachable by anyone who has just
-- been refused, which is exactly the population most motivated to
-- hammer it. One open request per address stopped the queue filling
-- with duplicates, but nothing stopped an address filing another the
-- moment one was closed, forever.
--
-- Expiry matters for a different reason: an unanswered request is a
-- promise nobody kept. Left open they accumulate until the queue is
-- ignored, which is worse than not offering the form.
ALTER TABLE unblock_request
  ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

-- Existing open requests get a deadline from their creation date, so
-- the backlog drains on the same rule as new ones rather than living
-- forever because it predates the column.
UPDATE unblock_request
   SET expires_at = created_at + interval '5 days'
 WHERE expires_at IS NULL AND state = 'open';

-- The rate limit counts recent submissions per address, including the
-- ones that were refused as duplicates: a caller who cannot tell the
-- difference must not be able to spend attempts for free.
CREATE TABLE IF NOT EXISTS unblock_attempt (
  id         BIGSERIAL PRIMARY KEY,
  tenant_id  BIGINT NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
  ip         INET NOT NULL,
  at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS unblock_attempt_ip_at ON unblock_attempt (tenant_id, ip, at DESC);
