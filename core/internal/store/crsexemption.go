package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

// CRSExemption is one narrow hole in the CrowdSec AppSec rule set.
type CRSExemption struct {
	ID          int64      `json:"id"`
	RuleID      string     `json:"rule_id"`
	Band        string     `json:"band"`
	Host        string     `json:"host"`
	PathPrefix  string     `json:"path_prefix"`
	Reason      string     `json:"reason"`
	FromAlert   *int64     `json:"from_alert,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ReviewAfter *time.Time `json:"review_after,omitempty"`
	Enabled     bool       `json:"enabled"`
	// Stale is computed, not stored: an exemption nobody has looked at
	// since its review date is a hole that has outlived its reason.
	Stale bool `json:"stale"`
}

func (s *Store) CRSExemptions(ctx context.Context, tenant int64) ([]CRSExemption, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, rule_id, band, host, path_prefix, reason, from_alert,
		       created_by, created_at, review_after, enabled
		FROM crowdsec_exemption WHERE tenant_id=$1
		ORDER BY rule_id, host, path_prefix`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CRSExemption{}
	now := time.Now()
	for rows.Next() {
		var e CRSExemption
		if err := rows.Scan(&e.ID, &e.RuleID, &e.Band, &e.Host, &e.PathPrefix,
			&e.Reason, &e.FromAlert, &e.CreatedBy, &e.CreatedAt,
			&e.ReviewAfter, &e.Enabled); err != nil {
			return nil, err
		}
		e.Stale = e.ReviewAfter != nil && now.After(*e.ReviewAfter)
		out = append(out, e)
	}
	return out, rows.Err()
}

// CRSExemptionAdd records one. The narrowness is checked here rather
// than trusted from the caller: an exemption with no rule is not an
// exemption, and one with neither host nor path is the whole rule set
// switched off for everybody.
func (s *Store) CRSExemptionAdd(ctx context.Context, tenant int64, e CRSExemption) (int64, error) {
	e.RuleID = strings.TrimSpace(e.RuleID)
	if e.RuleID == "" {
		return 0, errors.New("a rule id is required")
	}
	for _, r := range e.RuleID {
		if r < '0' || r > '9' {
			return 0, errors.New("a rule id is digits only, as CrowdSec reports it")
		}
	}
	if e.Band != "inband" {
		e.Band = "outofband"
	}
	e.Host = strings.TrimSpace(e.Host)
	e.PathPrefix = strings.TrimSpace(e.PathPrefix)
	if e.Host == "" && e.PathPrefix == "" {
		return 0, errors.New(
			"name a host or a path: an exemption with neither turns that rule off for the whole fleet")
	}
	// Ninety days by default. An exemption is a hole, and a hole with
	// no end date is one nobody will revisit.
	review := time.Now().AddDate(0, 0, 90)
	if e.ReviewAfter != nil {
		review = *e.ReviewAfter
	}
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO crowdsec_exemption
		  (tenant_id, rule_id, band, host, path_prefix, reason, from_alert,
		   created_by, review_after, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,true)
		ON CONFLICT (tenant_id, rule_id, band, host, path_prefix) DO UPDATE
		  SET reason=EXCLUDED.reason, enabled=true,
		      review_after=EXCLUDED.review_after
		RETURNING id`,
		tenant, e.RuleID, e.Band, e.Host, e.PathPrefix, e.Reason,
		e.FromAlert, e.CreatedBy, review).Scan(&id)
	return id, friendly(err)
}

func (s *Store) CRSExemptionDelete(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx,
		`DELETE FROM crowdsec_exemption WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CRSExemptionSetEnabled(ctx context.Context, tenant, id int64, on bool) error {
	ct, err := s.Pool.Exec(ctx,
		`UPDATE crowdsec_exemption SET enabled=$3 WHERE id=$1 AND tenant_id=$2`,
		id, tenant, on)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
