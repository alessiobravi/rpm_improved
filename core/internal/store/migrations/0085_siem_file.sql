-- An event file, for a collector agent on this host to read.
--
-- Wazuh 5.0 removed the syslog receiver. Not deprecated: removed. Its
-- configuration schema contains no occurrence of the word, the remote
-- section accepts only agent transports, and the daemon carries no
-- syslog code. An installation pointing at a 5.0 manager on port 514
-- is talking to nothing, and because 5.0 also discards events that
-- match no decoder without raising an error, the far end looks
-- perfectly healthy while receiving nothing at all.
--
-- The path that does work is an agent on this host reading a file and
-- shipping it over mutual TLS. That is also the better arrangement:
-- nothing on the wire can forge an event into the SIEM, no inbound
-- port is opened at either end, and a stalled feed shows up as a
-- disconnected agent instead of as silence.
--
-- Independent of the network collector. An installation can write the
-- file, send to a collector, or do both.
ALTER TABLE tenant_setting
  ADD COLUMN IF NOT EXISTS siem_file text;

-- The default is deliberately empty rather than a path. A file nobody
-- reads is just a disk filling up, so it is written only once an
-- operator has somewhere for it to go.
