package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type ProfileIn struct {
	Name               string `json:"name"`
	Description        string `json:"description"`
	Mode               string `json:"mode"`
	MinConfidence      string `json:"min_confidence"`
	CustomerSelectable bool   `json:"customer_selectable"`
	IsDefault          bool   `json:"is_default"`
	SortOrder          int    `json:"sort_order"`
}

var validModes = map[string]bool{
	"inactive": true, "detect": true, "detect-learn": true,
	"prevent-learn": true, "prevent": true,
}
var validConfidence = map[string]bool{"medium": true, "high": true, "critical": true}

func (p *ProfileIn) Validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("a profile needs a name")
	}
	if p.Mode == "" {
		p.Mode = "detect"
	}
	if !validModes[p.Mode] {
		return fmt.Errorf("unknown mode %q", p.Mode)
	}
	if p.MinConfidence == "" {
		p.MinConfidence = "high"
	}
	if !validConfidence[p.MinConfidence] {
		return fmt.Errorf("minimum confidence must be medium, high or critical, not %q", p.MinConfidence)
	}
	// A description is required, not optional. A profile called "strict" with
	// no explanation tells the next person nothing, and these are chosen by
	// people who did not write them.
	if strings.TrimSpace(p.Description) == "" {
		return errors.New("a profile needs a description: whoever picks it later did not write it")
	}
	return nil
}

func (s *Store) SaveProfile(ctx context.Context, tenant, id int64, in ProfileIn) (int64, error) {
	if err := in.Validate(); err != nil {
		return 0, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if in.IsDefault {
		// Exactly one default. Two would make "the default" ambiguous at the
		// moment a new host is created, which is the one moment it matters.
		if _, err := tx.Exec(ctx,
			`UPDATE waf_profile SET is_default=false WHERE tenant_id=$1`, tenant); err != nil {
			return 0, err
		}
	}
	if id == 0 {
		err := tx.QueryRow(ctx, `
			INSERT INTO waf_profile (tenant_id, name, description, mode, min_confidence,
			                         customer_selectable, is_default, sort_order)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tenant, in.Name, in.Description, in.Mode, in.MinConfidence,
			in.CustomerSelectable, in.IsDefault, in.SortOrder).Scan(&id)
		if err != nil {
			return 0, friendly(err)
		}
	} else {
		ct, err := tx.Exec(ctx, `
			UPDATE waf_profile SET name=$3, description=$4, mode=$5, min_confidence=$6,
			       customer_selectable=$7, is_default=$8, sort_order=$9
			WHERE id=$1 AND tenant_id=$2`,
			id, tenant, in.Name, in.Description, in.Mode, in.MinConfidence,
			in.CustomerSelectable, in.IsDefault, in.SortOrder)
		if err != nil {
			return 0, friendly(err)
		}
		if ct.RowsAffected() == 0 {
			return 0, ErrNotFound
		}
	}
	// Never leave a tenant with no default: the next host created would get
	// no profile at all and be served without inspection.
	var defaults int
	if err := tx.QueryRow(ctx,
		`SELECT count(*) FROM waf_profile WHERE tenant_id=$1 AND is_default`, tenant).Scan(&defaults); err != nil {
		return 0, err
	}
	if defaults == 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE waf_profile SET is_default=true WHERE id = (
			  SELECT id FROM waf_profile WHERE tenant_id=$1 ORDER BY sort_order, id LIMIT 1)`,
			tenant); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit(ctx)
}

// DeleteProfile refuses while anything uses it. Silently moving those hosts
// somewhere else would change what they enforce without anyone asking.
func (s *Store) DeleteProfile(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_host WHERE waf_profile_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("%d host(s) use this profile; move them first", used)
	}
	var isDefault bool
	if err := s.Pool.QueryRow(ctx,
		`SELECT is_default FROM waf_profile WHERE id=$1 AND tenant_id=$2`, id, tenant).Scan(&isDefault); err != nil {
		return ErrNotFound
	}
	if isDefault {
		return errors.New("this is the default profile; make another one the default first")
	}
	_, err := s.Pool.Exec(ctx, `DELETE FROM waf_profile WHERE id=$1 AND tenant_id=$2`, id, tenant)
	return err
}

// ProfileImpact answers "what will this change actually do?" before it is
// saved. Changing a shared profile changes every host on it at once, and the
// count is the difference between a considered edit and a surprise.
type ProfileImpact struct {
	Hosts       int      `json:"hosts"`
	Domains     []string `json:"domains"`
	FromMode    string   `json:"from_mode"`
	ToMode      string   `json:"to_mode"`
	WeakensProt bool     `json:"weakens_protection"`
}

var modeStrength = map[string]int{
	"inactive": 0, "detect": 1, "detect-learn": 2, "prevent-learn": 3, "prevent": 4,
}

func (s *Store) ProfileImpact(ctx context.Context, tenant, id int64, toMode string) (*ProfileImpact, error) {
	var from string
	if err := s.Pool.QueryRow(ctx,
		`SELECT mode FROM waf_profile WHERE id=$1 AND tenant_id=$2`, id, tenant).Scan(&from); err != nil {
		return nil, ErrNotFound
	}
	rows, err := s.Pool.Query(ctx,
		`SELECT domains[1] FROM proxy_host WHERE waf_profile_id=$1 AND enabled ORDER BY domains[1] LIMIT 50`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &ProfileImpact{FromMode: from, ToMode: toMode, Domains: []string{}}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out.Domains = append(out.Domains, d)
	}
	out.Hosts = len(out.Domains)
	out.WeakensProt = modeStrength[toMode] < modeStrength[from]
	return out, rows.Err()
}

// ------------------------------------------------------------ cache profiles

type CacheProfileView struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Valid200S int    `json:"valid_200_s"`
	StaleWR   bool   `json:"stale_while_revalidate"`
	HostCount int    `json:"host_count"`
}

func (s *Store) CacheProfiles(ctx context.Context, tenant int64) ([]CacheProfileView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT c.id, c.name, c.valid_200_s, c.stale_while_revalidate,
		       (SELECT count(*) FROM proxy_host p WHERE p.cache_profile_id = c.id)
		FROM cache_profile c WHERE c.tenant_id=$1 ORDER BY c.valid_200_s`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CacheProfileView{}
	for rows.Next() {
		var c CacheProfileView
		if err := rows.Scan(&c.ID, &c.Name, &c.Valid200S, &c.StaleWR, &c.HostCount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type CacheProfileIn struct {
	Name      string `json:"name"`
	Valid200S int    `json:"valid_200_s"`
	StaleWR   bool   `json:"stale_while_revalidate"`
}

func (s *Store) SaveCacheProfile(ctx context.Context, tenant, id int64, in CacheProfileIn) (int64, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return 0, errors.New("a cache profile needs a name")
	}
	// The name used to BE the nginx zone identifier, so it had to survive
	// nginx's rules for one, and "Static 10 minutes" was refused for
	// having a space in it. The zone is derived from the profile's id
	// now, so the name is just a name. Nothing here is interpolated into
	// configuration, so the only limit left is one that keeps it legible.
	if len([]rune(in.Name)) > 60 {
		return 0, errors.New("a cache profile name longer than 60 characters is " +
			"hard to pick out of a list; shorten it")
	}
	if strings.ContainsAny(in.Name, "\n\r\t") {
		return 0, errors.New("a cache profile name cannot contain line breaks or tabs")
	}
	if in.Valid200S < 0 {
		return 0, errors.New("a cache lifetime cannot be negative")
	}
	if in.Valid200S > 31536000 {
		return 0, errors.New("a cache lifetime over a year is almost certainly a mistake")
	}
	if id == 0 {
		err := s.Pool.QueryRow(ctx, `
			INSERT INTO cache_profile (tenant_id, name, valid_200_s, stale_while_revalidate)
			VALUES ($1,$2,$3,$4) RETURNING id`,
			tenant, in.Name, in.Valid200S, in.StaleWR).Scan(&id)
		return id, friendly(err)
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE cache_profile SET name=$3, valid_200_s=$4, stale_while_revalidate=$5
		WHERE id=$1 AND tenant_id=$2`, id, tenant, in.Name, in.Valid200S, in.StaleWR)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteCacheProfile(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_host WHERE cache_profile_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("%d host(s) use this cache profile; move them first", used)
	}
	ct, err := s.Pool.Exec(ctx, `DELETE FROM cache_profile WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ProfileSelectableBy reports whether an actor may attach this profile.
//
// customer_selectable existed as a column and a checkbox and enforced
// nothing: any role that could edit a host could put it on the strictest
// or the loosest profile you had. The flag is what makes delegating host
// editing safe, so it has to mean something.
//
// Anyone with policy.write chooses freely -- deciding what protection
// means is their job. Everyone else is limited to the set you marked.
func (s *Store) ProfileSelectable(ctx context.Context, tenant, profileID int64) (bool, string, error) {
	var ok bool
	var name string
	err := s.Pool.QueryRow(ctx,
		`SELECT customer_selectable, name FROM waf_profile WHERE id=$1 AND tenant_id=$2`,
		profileID, tenant).Scan(&ok, &name)
	if err != nil {
		return false, "", ErrNotFound
	}
	return ok, name, nil
}

// HostProfile is the profile a host currently carries, or 0.
func (s *Store) HostProfile(ctx context.Context, tenant, hostID int64) (int64, error) {
	var id *int64
	err := s.Pool.QueryRow(ctx,
		`SELECT waf_profile_id FROM proxy_host WHERE id=$1 AND tenant_id=$2`,
		hostID, tenant).Scan(&id)
	if err != nil || id == nil {
		return 0, err
	}
	return *id, nil
}
