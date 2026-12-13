package store

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// LocationIn is one routed path as the API accepts it.
type LocationIn struct {
	Path       string      `json:"path"`
	MatchType  string      `json:"match_type"`
	Scheme     string      `json:"scheme"`
	Backends   []BackendIn `json:"backends"`
	Balance    string      `json:"balance_method"`
	Websockets *bool       `json:"websockets"`
	Advanced   string      `json:"advanced_config"`
	ConnectS   int         `json:"connect_timeout_s"`
}

var reLocPath = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)

// Validate refuses a route that nginx would accept and nobody meant.
func (l *LocationIn) Validate() error {
	l.Path = strings.TrimSpace(l.Path)
	if l.MatchType == "" {
		l.MatchType = "prefix"
	}
	if l.Scheme == "" {
		l.Scheme = "http"
	}
	if l.Balance == "" {
		l.Balance = "round_robin"
	}
	switch l.MatchType {
	case "prefix", "exact":
		if !reLocPath.MatchString(l.Path) {
			return fmt.Errorf("path %q must start with / and contain no spaces", l.Path)
		}
		// "/" as a routed path would collide with the host's own
		// fallback location, and nginx refuses a duplicate location.
		if l.Path == "/" && l.MatchType == "prefix" {
			return fmt.Errorf(`"/" is the site's own location; route a sub-path instead`)
		}
	case "regex":
		if strings.TrimSpace(l.Path) == "" {
			return fmt.Errorf("a regex route needs a pattern")
		}
		if _, err := regexp.Compile(l.Path); err != nil {
			return fmt.Errorf("regex %q does not compile: %w", l.Path, err)
		}
		// A brace or a semicolon would close the location block early
		// and let the rest be read as configuration. Same class as the
		// snippet escape in ADR-016.
		if strings.ContainsAny(l.Path, "{};\n\r") {
			return fmt.Errorf("a regex route may not contain { } ; or a newline")
		}
	default:
		return fmt.Errorf("match_type %q is not prefix, exact or regex", l.MatchType)
	}
	if l.Scheme != "http" && l.Scheme != "https" {
		return fmt.Errorf("scheme %q is not http or https", l.Scheme)
	}
	switch l.Balance {
	case "round_robin", "least_conn", "ip_hash", "sticky":
	default:
		return fmt.Errorf("balance_method %q is not recognised", l.Balance)
	}
	if len(l.Backends) == 0 {
		return fmt.Errorf("route %s has no backend", l.Path)
	}
	live := 0
	for i := range l.Backends {
		b := &l.Backends[i]
		if strings.TrimSpace(b.Host) == "" {
			return fmt.Errorf("route %s has a backend with no host", l.Path)
		}
		if b.Port < 1 || b.Port > 65535 {
			return fmt.Errorf("route %s: port %d is out of range", l.Path, b.Port)
		}
		if b.Weight == 0 {
			b.Weight = 1
		}
		if !b.Down && !b.Backup {
			live++
		}
	}
	// All-backup is a pool nginx refuses to load: "no live upstreams".
	if live == 0 {
		return fmt.Errorf("route %s has no primary backend; at least one must be neither backup nor down", l.Path)
	}
	if l.ConnectS == 0 {
		l.ConnectS = 5
	}
	return nil
}

// LocationsForHosts loads every routed path for the given hosts in one
// query, so rendering a fleet does not issue one per host.
func (s *Store) LocationsForHosts(ctx context.Context, hostIDs []int64) (map[int64][]model.Location, error) {
	out := map[int64][]model.Location{}
	if len(hostIDs) == 0 {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT l.id, l.proxy_host_id, l.path, l.match_type, l.scheme,
		       l.balance_method, l.sticky_cookie, l.connect_timeout_s,
		       l.max_fails, l.fail_timeout_s, l.websockets, l.advanced_config
		FROM proxy_host_location l
		WHERE l.proxy_host_id = ANY($1)
		ORDER BY l.proxy_host_id, length(l.path) DESC, l.path`, hostIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byID := map[int64]*model.Location{}
	order := map[int64][]int64{}
	for rows.Next() {
		var hostID int64
		var l model.Location
		var sticky string
		var maxFails, failT, connT int
		if err := rows.Scan(&l.ID, &hostID, &l.Path, &l.MatchType, &l.Scheme,
			&l.Upstream.BalanceMethod, &sticky, &connT,
			&maxFails, &failT, &l.Websockets, &l.Advanced); err != nil {
			return nil, err
		}
		l.Upstream.Name = fmt.Sprintf("rpm_loc_%d", l.ID)
		l.Upstream.StickyCookie = sticky
		l.Upstream.ConnectTimeoutS, l.Upstream.MaxFails, l.Upstream.FailTimeoutS = connT, maxFails, failT
		l.Upstream.Keepalive = 32
		cp := l
		byID[l.ID] = &cp
		order[hostID] = append(order[hostID], l.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(byID) == 0 {
		return out, nil
	}
	ids := make([]int64, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	brows, err := s.Pool.Query(ctx, `
		SELECT location_id, id, host, port, weight, backup, down
		FROM proxy_host_location_backend
		WHERE location_id = ANY($1) ORDER BY location_id, sort_order, id`, ids)
	if err != nil {
		return nil, err
	}
	defer brows.Close()
	for brows.Next() {
		var locID int64
		var b model.UpstreamServer
		if err := brows.Scan(&locID, &b.ID, &b.Host, &b.Port, &b.Weight, &b.Backup, &b.Down); err != nil {
			return nil, err
		}
		if l := byID[locID]; l != nil {
			l.Upstream.Servers = append(l.Upstream.Servers, b)
		}
	}
	if err := brows.Err(); err != nil {
		return nil, err
	}
	for hostID, lids := range order {
		for _, id := range lids {
			if l := byID[id]; l != nil {
				out[hostID] = append(out[hostID], *l)
			}
		}
		// Longest path first, so the rendered file reads in the order
		// nginx actually resolves. Exact matches lead, since they win
		// over every prefix no matter where they appear.
		ls := out[hostID]
		sort.SliceStable(ls, func(i, j int) bool {
			if (ls[i].MatchType == "exact") != (ls[j].MatchType == "exact") {
				return ls[i].MatchType == "exact"
			}
			return len(ls[i].Path) > len(ls[j].Path)
		})
		out[hostID] = ls
	}
	return out, nil
}

// ReplaceLocations rewrites a host's routed paths inside the caller's
// transaction, so a half-applied set never reaches a render.
func (s *Store) replaceLocations(ctx context.Context, tx pgx.Tx, hostID int64, in []LocationIn) error {
	if _, err := tx.Exec(ctx, `DELETE FROM proxy_host_location WHERE proxy_host_id=$1`, hostID); err != nil {
		return err
	}
	for i, l := range in {
		var locID int64
		err := tx.QueryRow(ctx, `
			INSERT INTO proxy_host_location
			  (proxy_host_id, path, match_type, scheme, balance_method,
			   connect_timeout_s, websockets, advanced_config, sort_order)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
			hostID, l.Path, l.MatchType, l.Scheme, l.Balance,
			l.ConnectS, l.Websockets == nil || *l.Websockets, l.Advanced, i).Scan(&locID)
		if err != nil {
			return fmt.Errorf("route %s: %w", l.Path, err)
		}
		for j, b := range l.Backends {
			if _, err := tx.Exec(ctx, `
				INSERT INTO proxy_host_location_backend
				  (location_id, host, port, weight, backup, down, sort_order)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`,
				locID, b.Host, b.Port, b.Weight, b.Backup, b.Down, j); err != nil {
				return fmt.Errorf("route %s backend %s:%d: %w", l.Path, b.Host, b.Port, err)
			}
		}
	}
	return nil
}
