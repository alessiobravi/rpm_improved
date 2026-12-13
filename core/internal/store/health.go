package store

import (
	"context"

	"github.com/alessiobravi/rpm_improved/core/internal/health"
)

func (s *Store) SaveBackendHealth(ctx context.Context, hostID int64, r health.BackendResult) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO host_health (proxy_host_id, backend_ok, backend_status, backend_ms,
		                         backend_detail, backend_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (proxy_host_id) DO UPDATE SET
		  backend_ok=EXCLUDED.backend_ok, backend_status=EXCLUDED.backend_status,
		  backend_ms=EXCLUDED.backend_ms, backend_detail=EXCLUDED.backend_detail,
		  backend_at=now()`,
		hostID, r.OK, r.Status, r.MS, r.Detail)
	return err
}

func (s *Store) SaveDNSHealth(ctx context.Context, hostID int64, r health.DNSResult) error {
	// Belt and braces. The caller should never hand us nil, but this column
	// is NOT NULL and a background loop that fails here reports "never
	// checked" forever.
	if r.Resolved == nil {
		r.Resolved = []string{}
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO host_health (proxy_host_id, dns_state, dns_detail, dns_resolved, dns_at)
		VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (proxy_host_id) DO UPDATE SET
		  dns_state=EXCLUDED.dns_state, dns_detail=EXCLUDED.dns_detail,
		  dns_resolved=EXCLUDED.dns_resolved, dns_at=now()`,
		hostID, r.State, r.Detail, r.Resolved)
	return err
}

type HostHealth struct {
	HostID        int64    `json:"proxy_host_id"`
	Domain        string   `json:"domain"`
	BackendOK     *bool    `json:"backend_ok"`
	BackendStatus *int     `json:"backend_status"`
	BackendMS     *int64   `json:"backend_ms"`
	BackendDetail string   `json:"backend_detail"`
	BackendAt     *string  `json:"backend_at"`
	DNSState      string   `json:"dns_state"`
	DNSDetail     string   `json:"dns_detail"`
	DNSResolved   []string `json:"dns_resolved"`
	DNSAt         *string  `json:"dns_at"`

	TechServer   string   `json:"tech_server"`
	TechPowered  string   `json:"tech_powered"`
	TechTitle    string   `json:"tech_title"`
	TechDetected []string `json:"tech_detected"`
	TechNotable  []string `json:"tech_notable"`
	TechAt       *string  `json:"tech_at"`
}

func (s *Store) Health(ctx context.Context, tenant int64) ([]HostHealth, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT h.id, h.domains[1], hh.backend_ok, hh.backend_status, hh.backend_ms,
		       COALESCE(hh.backend_detail,''),
		       to_char(hh.backend_at,'YYYY-MM-DD HH24:MI:SS'),
		       COALESCE(hh.dns_state,''), COALESCE(hh.dns_detail,''),
		       COALESCE(hh.dns_resolved,'{}'),
		       to_char(hh.dns_at,'YYYY-MM-DD HH24:MI:SS'),
		       COALESCE(hh.tech_server,''), COALESCE(hh.tech_powered,''),
		       COALESCE(hh.tech_title,''), COALESCE(hh.tech_detected,'{}'),
		       COALESCE(hh.tech_notable,'{}'),
		       to_char(hh.tech_at,'YYYY-MM-DD HH24:MI:SS')
		FROM proxy_host h LEFT JOIN host_health hh ON hh.proxy_host_id = h.id
		WHERE h.tenant_id=$1 AND h.enabled ORDER BY h.domains[1]`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostHealth{}
	for rows.Next() {
		var h HostHealth
		if err := rows.Scan(&h.HostID, &h.Domain, &h.BackendOK, &h.BackendStatus,
			&h.BackendMS, &h.BackendDetail, &h.BackendAt, &h.DNSState,
			&h.DNSDetail, &h.DNSResolved, &h.DNSAt,
			&h.TechServer, &h.TechPowered, &h.TechTitle,
			&h.TechDetected, &h.TechNotable, &h.TechAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PublicAddresses is what a visitor resolves this fleet to. It cannot be
// discovered from inside -- a proxy sees its own container address, not the
// one in DNS -- so it is configured per node.
func (s *Store) PublicAddresses(ctx context.Context, tenant int64) ([]string, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT unnest(public_addresses) FROM node WHERE tenant_id=$1 AND enabled`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveTech records what the backend looked like.
//
// Empty slices are written as empty arrays, never nil: the columns are NOT
// NULL, and a nil slice becomes SQL NULL. That has bitten this codebase
// twice already, so it is handled here rather than relied on at the call
// site.
func (s *Store) SaveTech(ctx context.Context, hostID int64, server, powered, title string, detected, notable []string) error {
	if detected == nil {
		detected = []string{}
	}
	if notable == nil {
		notable = []string{}
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO host_health (proxy_host_id, tech_server, tech_powered, tech_title,
		                         tech_detected, tech_notable, tech_at)
		VALUES ($1,$2,$3,$4,$5,$6,now())
		ON CONFLICT (proxy_host_id) DO UPDATE SET
			tech_server=$2, tech_powered=$3, tech_title=$4,
			tech_detected=$5, tech_notable=$6, tech_at=now()`,
		hostID, server, powered, title, detected, notable)
	return err
}

// SaveBackendHealth records one backend's result.
//
// Per backend, because the checker used to probe Servers[0] and nothing
// else: a pool of three reported healthy while two were dead, and nginx
// quietly failed requests into them until max_fails tripped -- over and
// over, because passive detection forgets after fail_timeout.
func (s *Store) SaveBackendHealth2(ctx context.Context, serverID int64, ok bool, status int, ms int64, detail string) error {
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO backend_health (upstream_server_id, ok, status, ms, detail, checked_at)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (upstream_server_id) DO UPDATE SET
			ok=$2, status=$3, ms=$4, detail=$5, checked_at=now()`,
		serverID, ok, status, ms, detail)
	return err
}

// BackendHealth is one server in a pool, with its last result.
type BackendHealth struct {
	ID        int64   `json:"id"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Weight    int     `json:"weight"`
	Backup    bool    `json:"backup"`
	Down      bool    `json:"down"`
	OK        *bool   `json:"ok"`
	Status    *int    `json:"status,omitempty"`
	MS        *int64  `json:"ms,omitempty"`
	Detail    string  `json:"detail,omitempty"`
	CheckedAt *string `json:"checked_at,omitempty"`
}

// HostBackends lists a host's pool with health, in the order nginx has
// them so the panel and the config agree.
func (s *Store) HostBackends(ctx context.Context, tenant, hostID int64) ([]BackendHealth, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT us.id, us.host, us.port, us.weight, us.backup, us.down,
		       bh.ok, bh.status, bh.ms, COALESCE(bh.detail,''),
		       to_char(bh.checked_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM proxy_host ph
		JOIN upstream u          ON u.id = ph.upstream_id
		JOIN upstream_server us  ON us.upstream_id = u.id
		LEFT JOIN backend_health bh ON bh.upstream_server_id = us.id
		WHERE ph.id=$1 AND ph.tenant_id=$2
		ORDER BY us.backup, us.id`, hostID, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BackendHealth{}
	for rows.Next() {
		var b BackendHealth
		if err := rows.Scan(&b.ID, &b.Host, &b.Port, &b.Weight, &b.Backup, &b.Down,
			&b.OK, &b.Status, &b.MS, &b.Detail, &b.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
