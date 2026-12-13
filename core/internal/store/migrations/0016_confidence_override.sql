-- Per-host minimum confidence, overriding the profile.
--
-- The profile is the right place for this decision almost always. The
-- exception is a single noisy application that needs a higher bar while
-- everything else on the same profile stays where it is -- moving it to its
-- own profile for one setting defeats the point of profiles.
--
-- NULL means "use the profile", which is different from "medium": a host
-- that silently reverted to the loosest setting would be the sort of quiet
-- weakening this project exists to prevent.
ALTER TABLE proxy_host ADD COLUMN min_confidence_override TEXT
    CHECK (min_confidence_override IN ('medium','high','critical'));
