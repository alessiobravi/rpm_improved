package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// DNSProvider is a stored credential set.
//
// Settings are NEVER returned by the list call. A credential that can be
// read back from the API is a credential that leaks through a screenshot,
// a browser cache, or a support ticket. HasSecret says whether one is
// stored so the form can show "set" rather than an empty box that looks
// like nothing was saved.
type DNSProvider struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Fields    []string `json:"fields"`
	HasSecret bool     `json:"has_secret"`
	UsedBy    int      `json:"used_by"`
}

func (s *Store) DNSProviders(ctx context.Context, tenant int64) ([]DNSProvider, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT d.id, d.name, d.kind, d.settings,
		       (SELECT count(*) FROM certificate c WHERE c.dns_provider_id = d.id)
		FROM dns_provider d WHERE d.tenant_id=$1 ORDER BY lower(d.name)`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSProvider{}
	for rows.Next() {
		var p DNSProvider
		var raw []byte
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &raw, &p.UsedBy); err != nil {
			return nil, err
		}
		var m map[string]string
		_ = json.Unmarshal(raw, &m)
		p.Fields = make([]string, 0, len(m))
		for k, v := range m {
			p.Fields = append(p.Fields, k)
			if v != "" && (strings.Contains(k, "token") || strings.Contains(k, "secret") ||
				strings.Contains(k, "key") || strings.Contains(k, "auth")) {
				p.HasSecret = true
			}
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DNSProviderSettings is for the issuer, not for the API. Nothing that
// calls this should put the result in a response.
func (s *Store) DNSProviderSettings(ctx context.Context, tenant, id int64) (string, map[string]string, error) {
	var kind string
	var raw []byte
	err := s.Pool.QueryRow(ctx,
		`SELECT kind, settings FROM dns_provider WHERE id=$1 AND tenant_id=$2`,
		id, tenant).Scan(&kind, &raw)
	if err != nil {
		return "", nil, ErrNotFound
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", nil, err
	}
	return kind, m, nil
}

func (s *Store) SaveDNSProvider(ctx context.Context, tenant, id int64, name, kind string, settings map[string]string) (int64, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return 0, errors.New("a DNS provider needs a name you will recognise later")
	}
	if strings.TrimSpace(kind) == "" {
		return 0, errors.New("choose which kind of provider this is")
	}
	b, err := json.Marshal(settings)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		err = s.Pool.QueryRow(ctx, `
			INSERT INTO dns_provider (tenant_id, name, kind, settings)
			VALUES ($1,$2,$3,$4) RETURNING id`, tenant, name, kind, b).Scan(&id)
		return id, friendly(err)
	}
	// An empty value means "leave it alone", so a form that shows "set"
	// instead of the secret can be saved without wiping the credential.
	ct, err := s.Pool.Exec(ctx, `
		UPDATE dns_provider
		SET name=$3, kind=$4,
		    settings = settings || (
		        SELECT COALESCE(jsonb_object_agg(k, v), '{}'::jsonb)
		        FROM jsonb_each_text($5::jsonb) AS e(k, v) WHERE v <> ''
		    )
		WHERE id=$1 AND tenant_id=$2`, id, tenant, name, kind, b)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteDNSProvider(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM certificate WHERE dns_provider_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return errors.New("certificates still use this provider; they would stop renewing")
	}
	ct, err := s.Pool.Exec(ctx,
		`DELETE FROM dns_provider WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// CertDNSProvider returns the provider a certificate should be proved
// with, or 0 for HTTP-01.
func (s *Store) CertDNSProvider(ctx context.Context, tenant, certID int64) (int64, error) {
	var id *int64
	err := s.Pool.QueryRow(ctx,
		`SELECT dns_provider_id FROM certificate WHERE id=$1 AND tenant_id=$2`,
		certID, tenant).Scan(&id)
	if err != nil || id == nil {
		return 0, err
	}
	return *id, nil
}

// CertKeyType is the key algorithm chosen for a certificate.
func (s *Store) CertKeyType(ctx context.Context, tenant, certID int64) (string, error) {
	var k string
	err := s.Pool.QueryRow(ctx,
		`SELECT COALESCE(key_type,'ecdsa') FROM certificate WHERE id=$1 AND tenant_id=$2`,
		certID, tenant).Scan(&k)
	return k, err
}
