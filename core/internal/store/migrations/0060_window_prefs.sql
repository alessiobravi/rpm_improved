-- Where this person likes the floating windows.
--
-- The request diagram and the host editor are both overlays, and on
-- a short screen they land on top of each other. Dragging them apart
-- only helps if the next one opens where it was left, and where a
-- window sits is a matter of how one person works rather than
-- anything about the fleet -- so it belongs to the user, not to the
-- host, and not to the browser they happened to use.
--
-- Presentation, like flow_layout: nothing here reaches a proxy, and
-- an empty object is the normal state.
ALTER TABLE app_user
  ADD COLUMN IF NOT EXISTS window_prefs JSONB NOT NULL DEFAULT '{}'::jsonb;
