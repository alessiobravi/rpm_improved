-- Profile names read as sentences, so they start like one.
--
-- They were seeded lower case and shown lower case, which looked like
-- a bug beside every other name in the interface. The display layer
-- capitalises defensively, but the stored value is what an API client
-- and an audit entry see, so it is fixed here too.
UPDATE waf_profile
   SET name = upper(left(name, 1)) || substr(name, 2)
 WHERE name <> '' AND left(name, 1) = lower(left(name, 1));
