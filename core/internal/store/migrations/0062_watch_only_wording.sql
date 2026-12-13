-- Say what "watch only" actually is.
--
-- It renders `override-mode: inactive`, which is the same policy a
-- host with no profile at all gets, and the dashboard counts both as
-- unprotected (`w.id IS NULL OR w.mode='inactive'`). The old wording
-- described the behaviour correctly and left someone comparing it
-- with "Not inspected" unable to tell them apart, because on the
-- proxy there is nothing to tell apart.
--
-- What it is for is being a *named group*: the sites parked on it
-- move to a real profile in one edit, where sites left with no
-- profile have to be changed one at a time.
--
-- Only rows still carrying the seeded text are touched. A description
-- somebody has written themselves is theirs.
UPDATE waf_profile
   SET description = 'Inspects nothing and records nothing, exactly as having no '
                  || 'profile does — these sites count as unprotected. Its use is '
                  || 'as a group: park a site here while proving it works, then '
                  || 'move the whole group onto a real profile in one edit.'
 WHERE mode = 'inactive'
   AND description = 'Inspects nothing and records nothing. Use while proving a site works at all.';
