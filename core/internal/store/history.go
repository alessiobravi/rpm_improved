package store

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// NodeMetricIn is one sample as the agent reported it.
type NodeMetricIn struct {
	Load1      float64
	CPUPercent float64
	MemUsedMB  int64
	MemTotalMB int64
	DiskUsedMB int64
	DiskFreeMB int64
}

// RecordNodeMetrics stores one sample.
//
// Rounded to the minute so a poll every few seconds does not write a
// row per poll: the primary key collapses them and the last sample in
// each minute wins. A graph at second resolution answers no question
// anyone asks and costs a row every time.
func (s *Store) RecordNodeMetrics(ctx context.Context, nodeID int64, m NodeMetricIn) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO node_metric_sample
		  (node_id, at, load1, cpu_percent, mem_used_mb, mem_total_mb, disk_used_mb, disk_free_mb)
		VALUES ($1, date_trunc('minute', now()), $2,$3,$4,$5,$6,$7)
		ON CONFLICT (node_id, at) DO UPDATE SET
		  load1=EXCLUDED.load1, cpu_percent=EXCLUDED.cpu_percent,
		  mem_used_mb=EXCLUDED.mem_used_mb, mem_total_mb=EXCLUDED.mem_total_mb,
		  disk_used_mb=EXCLUDED.disk_used_mb, disk_free_mb=EXCLUDED.disk_free_mb`,
		nodeID, m.Load1, m.CPUPercent, m.MemUsedMB, m.MemTotalMB, m.DiskUsedMB, m.DiskFreeMB)
	return err
}

// MetricPoint is one sample on the way out.
type MetricPoint struct {
	At         string  `json:"at"`
	Load1      float64 `json:"load1"`
	CPUPercent float64 `json:"cpu_percent"`
	MemUsedMB  int64   `json:"mem_used_mb"`
	MemTotalMB int64   `json:"mem_total_mb"`
	DiskUsedMB int64   `json:"disk_used_mb"`
	DiskFreeMB int64   `json:"disk_free_mb"`
}

// NodeMetricHistory returns samples for one node over a window.
func (s *Store) NodeMetricHistory(ctx context.Context, nodeID int64, hours int) ([]MetricPoint, error) {
	if hours <= 0 || hours > 24*90 {
		hours = 24
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
		       load1, cpu_percent, mem_used_mb, mem_total_mb, disk_used_mb, disk_free_mb
		FROM node_metric_sample
		WHERE node_id=$1 AND at > now() - make_interval(hours => $2)
		ORDER BY at`, nodeID, hours)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MetricPoint{}
	for rows.Next() {
		var p MetricPoint
		if err := rows.Scan(&p.At, &p.Load1, &p.CPUPercent, &p.MemUsedMB,
			&p.MemTotalMB, &p.DiskUsedMB, &p.DiskFreeMB); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// bucketCols maps njs's bucket index onto its column.
var bucketCols = []string{"b10", "b25", "b50", "b100", "b250", "b500", "b1000", "b2500", "b5000", "bover"}

// RecordPerf turns the node's cumulative counters into hourly deltas.
//
// The keys arrive mixed in with the plain per-host request counts:
// "~c|host|HIT" for a cache outcome and "~l|host|3" for a latency
// bucket. A hostname cannot begin with "~", so the three kinds never
// collide in the one shared dictionary.
func (s *Store) RecordPerf(ctx context.Context, tenant, nodeID int64, counters map[string]int64) error {
	type delta struct {
		hits, misses, bypass, expired int64
		buckets                       [10]int64
	}
	byHost := map[string]*delta{}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	for key, now := range counters {
		if !strings.HasPrefix(key, "~c|") && !strings.HasPrefix(key, "~l|") {
			continue
		}
		parts := strings.SplitN(key, "|", 3)
		if len(parts) != 3 {
			continue
		}
		kind, host, what := parts[0], parts[1], parts[2]

		var prev int64
		var seen bool
		err := tx.QueryRow(ctx,
			`SELECT counter FROM perf_cursor WHERE node_id=$1 AND key=$2`, nodeID, key).Scan(&prev)
		seen = err == nil
		if _, err := tx.Exec(ctx, `
			INSERT INTO perf_cursor (node_id, key, counter, seen_at)
			VALUES ($1,$2,$3,now())
			ON CONFLICT (node_id, key) DO UPDATE SET counter=EXCLUDED.counter, seen_at=now()`,
			nodeID, key, now); err != nil {
			return err
		}
		// A counter that went BACKWARDS means nginx restarted and the
		// shared dictionary began again at zero. That is a gap: skip
		// it and re-baseline, never record a negative.
		if seen && now < prev {
			continue
		}
		// First sight is prev = 0, not "skip".
		//
		// These counters genuinely start at zero, and a key only
		// appears the first time that host serves a request of that
		// kind -- so skipping it threw away the entire first interval.
		// The cursor lives in the database, so a control-plane restart
		// does not re-trigger this, and an nginx restart is caught by
		// the backwards case above.
		if !seen {
			prev = 0
		}
		d := now - prev
		if d == 0 {
			continue
		}
		if byHost[host] == nil {
			byHost[host] = &delta{}
		}
		e := byHost[host]
		if kind == "~c" {
			switch strings.ToUpper(what) {
			case "HIT":
				e.hits += d
			case "MISS":
				e.misses += d
			case "BYPASS":
				e.bypass += d
			case "EXPIRED", "STALE", "UPDATING", "REVALIDATED":
				e.expired += d
			}
			continue
		}
		if i, cerr := strconv.Atoi(what); cerr == nil && i >= 0 && i < len(e.buckets) {
			e.buckets[i] += d
		}
	}

	hour := time.Now().UTC().Truncate(time.Hour)
	for host, e := range byHost {
		var hostID *int64
		var id int64
		if qerr := tx.QueryRow(ctx,
			`SELECT id FROM proxy_host WHERE tenant_id=$1 AND $2 = ANY(domains) LIMIT 1`,
			tenant, host).Scan(&id); qerr == nil {
			hostID = &id
		} else {
			// A name nginx served that no host here claims -- the
			// default site, or one just deleted. Counted against the
			// tenant rather than dropped.
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO host_perf_hourly
			  (tenant_id, hour, proxy_host_id, hits, misses, bypass, expired,
			   b10,b25,b50,b100,b250,b500,b1000,b2500,b5000,bover)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			ON CONFLICT (tenant_id, hour, proxy_host_id) DO UPDATE SET
			  hits=host_perf_hourly.hits+EXCLUDED.hits,
			  misses=host_perf_hourly.misses+EXCLUDED.misses,
			  bypass=host_perf_hourly.bypass+EXCLUDED.bypass,
			  expired=host_perf_hourly.expired+EXCLUDED.expired,
			  b10=host_perf_hourly.b10+EXCLUDED.b10,
			  b25=host_perf_hourly.b25+EXCLUDED.b25,
			  b50=host_perf_hourly.b50+EXCLUDED.b50,
			  b100=host_perf_hourly.b100+EXCLUDED.b100,
			  b250=host_perf_hourly.b250+EXCLUDED.b250,
			  b500=host_perf_hourly.b500+EXCLUDED.b500,
			  b1000=host_perf_hourly.b1000+EXCLUDED.b1000,
			  b2500=host_perf_hourly.b2500+EXCLUDED.b2500,
			  b5000=host_perf_hourly.b5000+EXCLUDED.b5000,
			  bover=host_perf_hourly.bover+EXCLUDED.bover`,
			tenant, hour, hostID, e.hits, e.misses, e.bypass, e.expired,
			e.buckets[0], e.buckets[1], e.buckets[2], e.buckets[3], e.buckets[4],
			e.buckets[5], e.buckets[6], e.buckets[7], e.buckets[8], e.buckets[9]); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// PerfPoint is one hour of cache outcomes and latency for a host.
type PerfPoint struct {
	Hour     string  `json:"hour"`
	HostID   *int64  `json:"proxy_host_id"`
	Hits     int64   `json:"hits"`
	Misses   int64   `json:"misses"`
	Bypass   int64   `json:"bypass"`
	Expired  int64   `json:"expired"`
	HitRatio float64 `json:"hit_ratio"`
	// Approximate, interpolated from buckets. Named so at every point
	// it is shown: a precise-looking number derived from a histogram is
	// a lie with a decimal point.
	P50      int64 `json:"p50_ms_approx"`
	P95      int64 `json:"p95_ms_approx"`
	P99      int64 `json:"p99_ms_approx"`
	Requests int64 `json:"requests"`
}

var bucketEdges = []int64{10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// percentileFromBuckets walks the histogram and interpolates inside the
// bucket the target falls in.
//
// The result cannot be better than the bucket width, so a p99 of 2500
// means "somewhere between 1000 and 2500". Reported as approximate
// rather than dressed up.
func percentileFromBuckets(b [10]int64, p float64) int64 {
	var total int64
	for _, v := range b {
		total += v
	}
	if total == 0 {
		return 0
	}
	target := float64(total) * p
	var cum int64
	var lower int64
	for i, v := range b {
		if float64(cum+v) >= target {
			if v == 0 {
				return bucketEdges[i]
			}
			frac := (target - float64(cum)) / float64(v)
			span := bucketEdges[i] - lower
			return lower + int64(frac*float64(span))
		}
		cum += v
		lower = bucketEdges[i]
	}
	return bucketEdges[len(bucketEdges)-1]
}

// HostPerf returns hourly performance for one host, or the whole tenant
// when hostID is nil.
func (s *Store) HostPerf(ctx context.Context, tenant int64, hostID *int64, hours int) ([]PerfPoint, error) {
	if hours <= 0 || hours > 24*90 {
		hours = 48
	}
	q := `
		SELECT to_char(hour, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), proxy_host_id,
		       sum(hits), sum(misses), sum(bypass), sum(expired),
		       sum(b10),sum(b25),sum(b50),sum(b100),sum(b250),
		       sum(b500),sum(b1000),sum(b2500),sum(b5000),sum(bover)
		FROM host_perf_hourly
		WHERE tenant_id=$1 AND hour > now() - make_interval(hours => $2)
		  AND ($3::bigint IS NULL OR proxy_host_id = $3)
		GROUP BY hour, proxy_host_id ORDER BY hour`
	rows, err := s.Pool.Query(ctx, q, tenant, hours, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PerfPoint{}
	for rows.Next() {
		var p PerfPoint
		var b [10]int64
		if err := rows.Scan(&p.Hour, &p.HostID, &p.Hits, &p.Misses, &p.Bypass, &p.Expired,
			&b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7], &b[8], &b[9]); err != nil {
			return nil, err
		}
		cacheable := p.Hits + p.Misses + p.Expired
		if cacheable > 0 {
			p.HitRatio = float64(p.Hits) / float64(cacheable)
		}
		for _, v := range b {
			p.Requests += v
		}
		p.P50 = percentileFromBuckets(b, 0.50)
		p.P95 = percentileFromBuckets(b, 0.95)
		p.P99 = percentileFromBuckets(b, 0.99)
		out = append(out, p)
	}
	return out, rows.Err()
}
