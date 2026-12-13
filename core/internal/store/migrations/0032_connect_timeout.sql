-- How long to wait for a backend to accept a connection.
--
-- Separate from fail_timeout, which is passive health: how long nginx
-- remembers that a backend failed. This is how long one attempt waits.
--
-- It matters more than it looks. A container that is STOPPED answers
-- "host unreachable" by hanging, not by refusing, so the connect runs to
-- its timeout. With the retry budget set to the same value, the first
-- dead backend consumed all of it and the visitor got a 504 while two
-- healthy backends sat idle -- measured here: 5 of 20 requests failed
-- with a backup pool that should have served every one.
ALTER TABLE upstream ADD COLUMN connect_timeout_s INT NOT NULL DEFAULT 3;
COMMENT ON COLUMN upstream.connect_timeout_s IS
  'Seconds to wait for one backend to accept. Short: a backend on the '
  'same network that cannot accept in three seconds is down. Raise it '
  'only for a backend across a slow link.';
