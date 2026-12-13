package store

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

type UnblockRequest struct {
	ID         int64  `json:"id"`
	IP         string `json:"ip"`
	IncidentID string `json:"incident_id"`
	Contact    string `json:"contact"`
	Reason     string `json:"reason"`
	State      string `json:"state"`
	DecidedBy  string `json:"decided_by,omitempty"`
	DecidedAt  string `json:"decided_at,omitempty"`
	CreatedAt  string `json:"created_at"`
	// StillBanned is filled in by the service from CrowdSec, not stored. A
	// request about an address that is no longer banned needs no decision.
	StillBanned *bool `json:"still_banned,omitempty"`
}

var ErrAlreadyOpen = errors.New("there is already an open request for this address")

func (s *Store) CreateUnblockRequest(ctx context.Context, tenant int64, ip, incident, contact, reason string) error {
	if net.ParseIP(strings.TrimSpace(ip)) == nil {
		return errors.New("that is not an IP address")
	}
	// Bounded, because these come from an unauthenticated form. A 4 KB
	// "reason" is not a reason, it is someone probing for a storage bug.
	trunc := func(v string, n int) string {
		v = strings.TrimSpace(v)
		if len(v) > n {
			return v[:n]
		}
		return v
	}
	ct, err := s.Pool.Exec(ctx, `
		INSERT INTO unblock_request (tenant_id, ip, incident_id, contact, reason)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (tenant_id, ip) WHERE state = 'open' DO NOTHING`,
		tenant, ip, trunc(incident, 64), trunc(contact, 200), trunc(reason, 1000))
	if err != nil {
		return friendly(err)
	}
	if ct.RowsAffected() == 0 {
		// Not an error the requester should be able to tell apart from
		// success -- see the handler -- but the store reports it honestly.
		return ErrAlreadyOpen
	}
	return nil
}

func (s *Store) UnblockRequests(ctx context.Context, tenant int64, state string) ([]UnblockRequest, error) {
	q := `SELECT id, host(ip), incident_id, contact, reason, state,
	             decided_by, decided_at, created_at
	      FROM unblock_request WHERE tenant_id=$1`
	args := []any{tenant}
	if state != "" && state != "all" {
		q += ` AND state=$2`
		args = append(args, state)
	}
	q += ` ORDER BY created_at DESC LIMIT 200`
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UnblockRequest{}
	for rows.Next() {
		var u UnblockRequest
		var decided *time.Time
		var created time.Time
		if err := rows.Scan(&u.ID, &u.IP, &u.IncidentID, &u.Contact, &u.Reason,
			&u.State, &u.DecidedBy, &decided, &created); err != nil {
			return nil, err
		}
		u.CreatedAt = created.UTC().Format(time.RFC3339)
		if decided != nil {
			u.DecidedAt = decided.UTC().Format(time.RFC3339)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) DecideUnblock(ctx context.Context, tenant, id int64, state, by string) (string, error) {
	if state != "granted" && state != "refused" {
		return "", errors.New("a request is either granted or refused")
	}
	var ip string
	err := s.Pool.QueryRow(ctx, `
		UPDATE unblock_request SET state=$3, decided_by=$4, decided_at=now()
		WHERE id=$1 AND tenant_id=$2 AND state='open'
		RETURNING host(ip)`, id, tenant, state, by).Scan(&ip)
	if err != nil {
		return "", ErrNotFound
	}
	return ip, nil
}
