package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

type Exception struct {
	ID          int64   `json:"id"`
	HostID      *int64  `json:"proxy_host_id"`
	HostDomain  string  `json:"host_domain,omitempty"`
	Name        string  `json:"name"`
	Action      string  `json:"action"`
	URL         string  `json:"url"`
	SourceIP    string  `json:"source_ip"`
	ParamName   string  `json:"param_name"`
	ParamValue  string  `json:"param_value"`
	Protection  string  `json:"protection"`
	Comment     string  `json:"comment"`
	FromEvent   string  `json:"from_event"`
	Enabled     bool    `json:"enabled"`
	CreatedAt   string  `json:"created_at"`
	CreatedBy   string  `json:"created_by"`
	ReviewAfter *string `json:"review_after"`
	Stale       bool    `json:"stale"`
}

// Validate refuses the shapes that quietly disable protection.
func (e *Exception) Validate() error {
	e.Name = strings.TrimSpace(e.Name)
	if e.Name == "" {
		return errors.New("an exception needs a name, so it can be found and removed later")
	}
	if e.Action == "" {
		e.Action = "accept"
	}
	if e.Action != "accept" && e.Action != "drop" {
		return fmt.Errorf("action must be accept or drop, not %q", e.Action)
	}
	e.URL = strings.TrimSpace(e.URL)
	e.SourceIP = strings.TrimSpace(e.SourceIP)
	e.ParamName = strings.TrimSpace(e.ParamName)
	e.ParamValue = strings.TrimSpace(e.ParamValue)
	e.Protection = strings.TrimSpace(e.Protection)

	// An exception with no conditions matches every request. Accepting that
	// would turn the WAF off for this host while the panel still shows it as
	// protected -- the exact condition this product exists to prevent.
	if e.URL == "" && e.SourceIP == "" && e.ParamName == "" &&
		e.ParamValue == "" && e.Protection == "" {
		return errors.New(
			"this exception has no conditions, so it would match every request and " +
				"switch protection off for this host. Narrow it by URL, parameter, source or protection")
	}
	// A bare "/" matches everything too, just less obviously.
	if e.URL == "/" && e.ParamName == "" && e.SourceIP == "" && e.Protection == "" {
		return errors.New(
			`a URL of "/" with no other condition matches every request; narrow it further`)
	}
	return nil
}

func (s *Store) Exceptions(ctx context.Context, tenant int64) ([]Exception, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT x.id, x.proxy_host_id, COALESCE(h.domains[1],''), x.name, x.action,
		       x.url, x.source_ip, x.param_name, x.param_value, x.protection,
		       x.comment, x.from_event, x.enabled,
		       to_char(x.created_at,'YYYY-MM-DD'), x.created_by,
		       to_char(x.review_after,'YYYY-MM-DD'),
		       (x.review_after IS NOT NULL AND x.review_after < now())
		FROM waf_exception x
		LEFT JOIN proxy_host h ON h.id = x.proxy_host_id
		WHERE x.tenant_id=$1 ORDER BY x.created_at DESC`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exception{}
	for rows.Next() {
		var e Exception
		if err := rows.Scan(&e.ID, &e.HostID, &e.HostDomain, &e.Name, &e.Action,
			&e.URL, &e.SourceIP, &e.ParamName, &e.ParamValue, &e.Protection,
			&e.Comment, &e.FromEvent, &e.Enabled, &e.CreatedAt, &e.CreatedBy,
			&e.ReviewAfter, &e.Stale); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) SaveException(ctx context.Context, tenant, id int64, e Exception, actor string) (int64, error) {
	if err := e.Validate(); err != nil {
		return 0, err
	}
	var review *time.Time
	if e.ReviewAfter != nil && *e.ReviewAfter != "" {
		if t, err := time.Parse("2006-01-02", *e.ReviewAfter); err == nil {
			review = &t
		}
	}
	if id == 0 {
		err := s.Pool.QueryRow(ctx, `
			INSERT INTO waf_exception (tenant_id, proxy_host_id, name, action, url,
			  source_ip, param_name, param_value, protection, comment, from_event,
			  enabled, created_by, review_after)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING id`,
			tenant, e.HostID, e.Name, e.Action, e.URL, e.SourceIP, e.ParamName,
			e.ParamValue, e.Protection, e.Comment, e.FromEvent, e.Enabled, actor, review).Scan(&id)
		return id, friendly(err)
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE waf_exception SET proxy_host_id=$3, name=$4, action=$5, url=$6,
		  source_ip=$7, param_name=$8, param_value=$9, protection=$10,
		  comment=$11, enabled=$12, review_after=$13
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, e.HostID, e.Name, e.Action, e.URL, e.SourceIP, e.ParamName,
		e.ParamValue, e.Protection, e.Comment, e.Enabled, review)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteException(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM waf_exception WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ExceptionsForRender returns enabled exceptions with the domains they apply
// to, so the renderer can attach each to the right policy rule.
func (s *Store) ExceptionsForRender(ctx context.Context, tenant int64) ([]Exception, error) {
	all, err := s.Exceptions(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]Exception, 0, len(all))
	for _, e := range all {
		if e.Enabled {
			out = append(out, e)
		}
	}
	return out, nil
}
