-- Detail that makes an event actionable rather than merely countable.
--
-- matched_sample is the payload that triggered the match. It is
-- attacker-controlled, so it is stored as data and never interpolated
-- anywhere that executes it; the interface renders it as text.
--
-- rule_name and practice_name are the per-event proof that a host's OWN mode
-- was applied rather than the fleet default -- the same question M4-6 answers
-- from the policy file, answered again by the event itself.
ALTER TABLE waf_event ADD COLUMN matched_sample   TEXT NOT NULL DEFAULT '';
ALTER TABLE waf_event ADD COLUMN matched_location TEXT NOT NULL DEFAULT '';
ALTER TABLE waf_event ADD COLUMN rule_name        TEXT NOT NULL DEFAULT '';
ALTER TABLE waf_event ADD COLUMN practice_name    TEXT NOT NULL DEFAULT '';
ALTER TABLE waf_event ADD COLUMN threat_level     INT  NOT NULL DEFAULT 0;
