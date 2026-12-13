package store

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// ErrTooManyRequests is returned when an address has filed too many
// unblock requests in the window.
var ErrTooManyRequests = errors.New("too many requests from this address")

// NoteUnblockAttempt records an attempt and says whether it is within
// the limit.
//
// The attempt is recorded before the verdict, so a refused caller
// still spends it. Counting only successes would let somebody who has
// hit the limit keep trying for free, which is the opposite of a rate
// limit.
func (s *Store) NoteUnblockAttempt(ctx context.Context, tenant int64, ip string, perHour int) error {
	if net.ParseIP(strings.TrimSpace(ip)) == nil {
		return errors.New("that is not an IP address")
	}
	if perHour <= 0 {
		return nil
	}
	if _, err := s.Pool.Exec(ctx,
		`INSERT INTO unblock_attempt (tenant_id, ip) VALUES ($1,$2)`, tenant, ip); err != nil {
		return err
	}
	var n int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM unblock_attempt
		 WHERE tenant_id=$1 AND ip=$2 AND at > now() - interval '1 hour'`,
		tenant, ip).Scan(&n); err != nil {
		return err
	}
	if n > perHour {
		return ErrTooManyRequests
	}
	return nil
}

// ExpireUnblockRequests closes requests nobody answered in time and
// returns how many.
func (s *Store) ExpireUnblockRequests(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE unblock_request
		   SET state='expired'
		 WHERE state='open' AND expires_at IS NOT NULL AND expires_at < now()`)
	if err != nil {
		return 0, err
	}
	// Attempts older than the window are only noise once they can no
	// longer affect a count.
	_, _ = s.Pool.Exec(ctx,
		`DELETE FROM unblock_attempt WHERE at < now() - interval '2 hours'`)
	return tag.RowsAffected(), nil
}

// SetUnblockDeadline stamps a new request with when it gives up.
func (s *Store) SetUnblockDeadline(ctx context.Context, tenant int64, ip string, days int) error {
	if days <= 0 {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `
		UPDATE unblock_request SET expires_at = created_at + make_interval(days => $3)
		 WHERE tenant_id=$1 AND ip=$2 AND state='open' AND expires_at IS NULL`,
		tenant, ip, days)
	return err
}

// OpenUnblockCount is what the arrival alert reports.
func (s *Store) OpenUnblockCount(ctx context.Context, tenant int64) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM unblock_request WHERE tenant_id=$1 AND state='open'`,
		tenant).Scan(&n)
	return n, err
}

var _ = time.Now
