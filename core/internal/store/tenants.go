package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// TenantIDs lists every organisation, oldest first.
//
// Background work resolved ONE configured tenant and served only that.
// With a second organisation its alerts never fired, its hosts were
// never health-checked and its attack rates were never examined -- and
// nothing said so, because a sweep that runs and finds nothing looks
// exactly like a sweep with nothing to do. Order is by id so the first
// organisation, the one the installation started as, is handled first.
func (s *Store) TenantIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id FROM tenant ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ErrNoOwner is returned when a domain belongs to no organisation.
var ErrNoOwner = errors.New("no organisation owns this domain")

// TenantByDomain finds which organisation owns a domain.
//
// An attack event names the site it hit, and that is the only honest way
// to attribute it. The sink used to ask the service for "the" tenant,
// which with two organisations filed every event under the first one:
// tenant B's attacks appeared on tenant A's dashboard, counted towards
// tenant A's rate alerts, and were forwarded to tenant A's collector.
// Nothing looked wrong on either screen.
func (s *Store) TenantByDomain(ctx context.Context, domain string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx,
		`SELECT tenant_id FROM proxy_host WHERE $1 = ANY(domains) LIMIT 1`, domain).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNoOwner
	}
	return id, err
}

// TenantByAgent finds the owner of the agent that shipped an event.
//
// The strongest answer after the site's own name, and better than any
// guess from an address: an agent is BOUND to a node and a tenant when
// it enrols, and that binding is a row somebody wrote rather than a
// string this code matched.
//
// It is what attributes a scan of the installation's bare IP. Nobody
// registers an installation's bare address as a site, so the domain
// lookup finds nothing, and those events -- real ones, from the
// internet -- were being refused and dropped.
func (s *Store) TenantByAgent(ctx context.Context, agentID string) (int64, error) {
	if agentID == "" {
		return 0, ErrNoOwner
	}
	var tid int64
	err := s.Pool.QueryRow(ctx,
		`SELECT tenant_id FROM appsec_agent WHERE agent_id = $1`, agentID).Scan(&tid)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNoOwner
	}
	return tid, err
}

// TenantByNodeAddress finds the organisation owning the node at an
// address, for an event whose domain matches no configured site -- a
// request to an address rather than a name, or to a host just removed.
func (s *Store) TenantByNodeAddress(ctx context.Context, addr string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		SELECT tenant_id FROM node
		WHERE agent_url LIKE '%' || $1 || '%' LIMIT 1`, addr).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNoOwner
	}
	return id, err
}

// ErrLastPlatformAdmin refuses the change that leaves an installation
// with nobody who can create an organisation or appoint a successor.
var ErrLastPlatformAdmin = errors.New(
	"this is the only platform owner; appoint another before standing this one down")

// SetPlatformAdmin promotes or stands down a platform owner.
//
// Nothing could do this: the flag was set by a migration on the first
// account ever created and never again. One owner, forever, and if that
// account was deleted the installation could no longer create an
// organisation or appoint anyone -- recoverable only by editing the
// database by hand.
//
// Standing down the last one is refused rather than warned about. The
// warning would arrive in a response nobody reads and the lockout would
// be discovered later, by someone who needs to add a customer.
func (s *Store) SetPlatformAdmin(ctx context.Context, userID int64, on bool) error {
	if !on {
		var others int
		if err := s.Pool.QueryRow(ctx,
			`SELECT count(*) FROM app_user WHERE platform_admin AND id <> $1 AND NOT is_disabled`,
			userID).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return ErrLastPlatformAdmin
		}
	}
	tag, err := s.Pool.Exec(ctx,
		`UPDATE app_user SET platform_admin = $2 WHERE id = $1`, userID, on)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// PlatformAdmins lists them, so an interface can show who holds the
// installation and refuse to strand it.
func (s *Store) PlatformAdmins(ctx context.Context) ([]int64, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT id FROM app_user WHERE platform_admin ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
