-- Traffic shaping, per host.
--
-- nginx's limit_rate is PER CONNECTION. On its own it is not a bandwidth
-- cap: a host with 200 connections at 1 MB/s each is using 200 MB/s. What
-- makes a real ceiling possible is pairing it with limit_conn keyed on
-- the server name, which bounds how many connections that host can have
-- at once. rate x connections is then a hard upper bound.
--
-- Both halves are stored because neither alone means anything.
CREATE TABLE host_traffic (
    proxy_host_id BIGINT PRIMARY KEY REFERENCES proxy_host(id) ON DELETE CASCADE,
    enabled       BOOLEAN NOT NULL DEFAULT false,

    -- 0 means no limit, throughout. Null would be more precise and far
    -- more annoying to read in every expression that uses it.
    max_connections     INT NOT NULL DEFAULT 0,
    connections_per_ip  INT NOT NULL DEFAULT 0,

    -- Kilobytes per second, per connection.
    rate_kbps           INT NOT NULL DEFAULT 0,
    -- Kilobytes served at full speed before the rate applies. Lets a page
    -- and its assets arrive quickly while a large download is still
    -- shaped; without it, shaping makes a small site feel broken.
    burst_kb            INT NOT NULL DEFAULT 0,

    -- Requests per second, and how many may arrive in a clump without
    -- being refused. Congestion control rather than bandwidth: this is
    -- what stops one client making a hundred expensive requests at once.
    requests_per_second INT NOT NULL DEFAULT 0,
    request_burst       INT NOT NULL DEFAULT 0,
    -- Whether a burst is delayed or refused. Delaying is kinder to a real
    -- client that briefly bunched up; refusing is better against a tool.
    request_nodelay     BOOLEAN NOT NULL DEFAULT false
);
