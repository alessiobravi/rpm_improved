package store

import (
	"context"
	"strings"
)

// RecordObservedHealth folds what a proxy ACTUALLY experienced serving
// real requests into the uptime history.
//
// The other signal in this file's neighbourhood is a probe: the control
// plane opens a connection to a backend and records whether it managed
// to. That answers "could I reach it just then", from a container on
// the control and management networks — and a proxied backend usually
// lives on the edge network, where the control plane is not. For any
// such backend the probe answers permanently "no" while the site serves
// perfectly, and that answer reaches the public status page.
//
// This is the honest signal. The proxy counts, in the log phase where
// the upstream variables are set, what each request's backend did:
//
//	~u|<host>|ok     a backend answered, and not with a 5xx
//	~u|<host>|fail   a 5xx FROM the backend, or no backend reached at all
//
// A 4xx is neither: the backend answered, about the request rather than
// about itself. A request nginx handled alone — a redirect, a refusal,
// a cache hit — touched no backend and is counted nowhere, which is why
// this cannot be derived from the status code.
//
// Counters are cumulative and reset when a worker restarts, so the
// delta is taken against the same cursor table RecordPerf uses and a
// reset reads as a gap rather than a negative.
func (s *Store) RecordObservedHealth(ctx context.Context, tenant, nodeID int64, counters map[string]int64) error {
	type delta struct{ ok, fail int64 }
	byHost := map[string]*delta{}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	for key, now := range counters {
		if !strings.HasPrefix(key, "~u|") {
			continue
		}
		parts := strings.SplitN(key, "|", 3)
		if len(parts) != 3 {
			continue
		}
		host, what := parts[1], parts[2]

		var prev int64
		seen := tx.QueryRow(ctx,
			`SELECT counter FROM perf_cursor WHERE node_id=$1 AND key=$2`,
			nodeID, key).Scan(&prev) == nil
		if _, err := tx.Exec(ctx, `
			INSERT INTO perf_cursor (node_id, key, counter, seen_at)
			VALUES ($1,$2,$3,now())
			ON CONFLICT (node_id, key) DO UPDATE SET counter=EXCLUDED.counter, seen_at=now()`,
			nodeID, key, now); err != nil {
			return err
		}
		// First sight of a counter is a baseline, not a burst of traffic
		// that happened in one poll. A counter that went backwards is a
		// worker restart, and the requests before it are not recoverable.
		if !seen || now < prev {
			continue
		}
		d := byHost[host]
		if d == nil {
			d = &delta{}
			byHost[host] = d
		}
		if what == "fail" {
			d.fail += now - prev
		} else {
			d.ok += now - prev
		}
	}

	for host, d := range byHost {
		if d.ok == 0 && d.fail == 0 {
			continue
		}
		// Matched by name, because that is what the proxy counted by. A
		// host the panel does not manage produces no row rather than a
		// row nobody can attribute.
		if _, err := tx.Exec(ctx, `
			INSERT INTO host_uptime_daily
			       (tenant_id, day, proxy_host_id, samples, failures, total_ms,
			        passive_samples, passive_failures)
			SELECT $1, current_date, h.id, 0, 0, 0, $3, $4
			  FROM proxy_host h
			 WHERE h.tenant_id = $1 AND $2 = ANY(h.domains)
			 LIMIT 1
			ON CONFLICT (tenant_id, day, proxy_host_id) DO UPDATE SET
			  passive_samples  = host_uptime_daily.passive_samples  + EXCLUDED.passive_samples,
			  passive_failures = host_uptime_daily.passive_failures + EXCLUDED.passive_failures`,
			tenant, host, d.ok+d.fail, d.fail); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
