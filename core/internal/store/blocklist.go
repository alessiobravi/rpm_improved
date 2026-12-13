package store

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// BlocklistSource is a list of addresses the operator chose to act on.
type BlocklistSource struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	URL          string     `json:"url"`
	Enabled      bool       `json:"enabled"`
	RefreshHours int        `json:"refresh_hours"`
	TTLHours     int        `json:"ttl_hours"`
	LastFetchAt  *time.Time `json:"last_fetch_at,omitempty"`
	LastCount    int        `json:"last_count"`
	LastError    string     `json:"last_error,omitempty"`
	// Derived, so a screen can say "due" without doing date arithmetic.
	Due bool `json:"due"`
}

func (s *Store) BlocklistSources(ctx context.Context, tenant int64) ([]BlocklistSource, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, url, enabled, refresh_hours, ttl_hours,
		       last_fetch_at, last_count, last_error,
		       (last_fetch_at IS NULL
		        OR last_fetch_at < now() - make_interval(hours => refresh_hours))
		FROM blocklist_source WHERE tenant_id=$1 ORDER BY name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BlocklistSource{}
	for rows.Next() {
		var b BlocklistSource
		if err := rows.Scan(&b.ID, &b.Name, &b.URL, &b.Enabled, &b.RefreshHours,
			&b.TTLHours, &b.LastFetchAt, &b.LastCount, &b.LastError, &b.Due); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// SaveBlocklistSource refuses anything that is not an http(s) URL.
//
// This is fetched by the server, so a file:// or a bare host would be
// the server reading its own disk or guessing a scheme on behalf of
// whoever typed it.
func (s *Store) SaveBlocklistSource(ctx context.Context, tenant, id int64,
	name, raw string, enabled bool, refreshHours, ttlHours int) (int64, error) {

	name = strings.TrimSpace(name)
	raw = strings.TrimSpace(raw)
	if name == "" {
		return 0, fmt.Errorf("a source needs a name — it becomes the origin on every decision it adds")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, fmt.Errorf("%q is not an http or https URL", raw)
	}
	if refreshHours < 1 || refreshHours > 168 {
		return 0, fmt.Errorf("refresh every 1 to 168 hours, not %d", refreshHours)
	}
	if ttlHours < 2 || ttlHours > 720 {
		return 0, fmt.Errorf("entries should last 2 to 720 hours, not %d", ttlHours)
	}
	// A TTL shorter than the refresh means every address expires before
	// the next run, so the list would enforce nothing for part of each
	// cycle.
	if ttlHours <= refreshHours {
		return 0, fmt.Errorf("entries last %dh but the list is only fetched every %dh, "+
			"so they would expire before the next run — give them at least %dh",
			ttlHours, refreshHours, refreshHours*2)
	}
	if id > 0 {
		tag, uerr := s.Pool.Exec(ctx, `
			UPDATE blocklist_source
			   SET name=$3, url=$4, enabled=$5, refresh_hours=$6, ttl_hours=$7
			 WHERE tenant_id=$1 AND id=$2`,
			tenant, id, name, raw, enabled, refreshHours, ttlHours)
		if uerr != nil {
			return 0, uerr
		}
		if tag.RowsAffected() == 0 {
			return 0, ErrNotFound
		}
		return id, nil
	}
	var newID int64
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO blocklist_source (tenant_id, name, url, enabled, refresh_hours, ttl_hours)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		tenant, name, raw, enabled, refreshHours, ttlHours).Scan(&newID)
	return newID, err
}

func (s *Store) DeleteBlocklistSource(ctx context.Context, tenant, id int64) error {
	tag, err := s.Pool.Exec(ctx,
		`DELETE FROM blocklist_source WHERE tenant_id=$1 AND id=$2`, tenant, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RecordBlocklistFetch(ctx context.Context, id int64, count int, errText string) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE blocklist_source
		   SET last_fetch_at=now(), last_count=$2, last_error=$3
		 WHERE id=$1`, id, count, errText)
	return err
}
