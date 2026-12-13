package store

import (
	"context"
	"fmt"
)

// Retention says how long each kind of record is kept, in days.
// Zero keeps a table forever, which is a choice an operator can make
// deliberately rather than one the product makes for them.
type Retention struct {
	Attacks int // waf_event: source addresses and request paths
	Logins  int // login_attempt: addresses and the email that was tried
	Audit   int // audit_log: who changed what
	Unblock int // unblock_request: contact details people volunteered
	Metrics int // node_metric_sample: no personal data, just volume
}

// PruneResult reports what a sweep removed, so it can be logged
// rather than happening invisibly.
type PruneResult map[string]int64

// Prune deletes records past their retention.
//
// An address is personal data, and this product records one for every
// attack, every sign-in attempt and every unblock request. Keeping
// them indefinitely is a decision nobody made on purpose: the tables
// simply had no delete path, so a fleet running for a year held a
// year of visitor addresses with no way to age them out.
//
// Aggregates are deliberately NOT pruned here. The daily rollups
// carry counts per site and no addresses, so they can outlive the
// events they came from -- which is what keeps a year-long graph
// working after the detail behind it has gone.
func (s *Store) Prune(ctx context.Context, r Retention) (PruneResult, error) {
	out := PruneResult{}
	step := func(name, q string, days int) error {
		if days <= 0 {
			return nil
		}
		tag, err := s.Pool.Exec(ctx, q, days)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if n := tag.RowsAffected(); n > 0 {
			out[name] = n
		}
		return nil
	}
	if err := step("waf_event",
		`DELETE FROM waf_event WHERE at < now() - make_interval(days => $1)`, r.Attacks); err != nil {
		return out, err
	}
	if err := step("login_attempt",
		`DELETE FROM login_attempt WHERE created_at < now() - make_interval(days => $1)`, r.Logins); err != nil {
		return out, err
	}
	if err := step("audit_log",
		`DELETE FROM audit_log WHERE created_at < now() - make_interval(days => $1)`, r.Audit); err != nil {
		return out, err
	}
	// Only requests that are finished with. One still open is somebody
	// waiting for an answer, however old it is.
	if err := step("unblock_request",
		`DELETE FROM unblock_request
		  WHERE state <> 'open' AND created_at < now() - make_interval(days => $1)`, r.Unblock); err != nil {
		return out, err
	}
	if err := step("node_metric_sample",
		`DELETE FROM node_metric_sample WHERE at < now() - make_interval(days => $1)`, r.Metrics); err != nil {
		return out, err
	}
	return out, nil
}
