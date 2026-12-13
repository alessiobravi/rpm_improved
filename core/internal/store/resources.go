package store

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"
	"net"
	"strconv"
	"strings"
	"time"
)

// ------------------------------------------------------------ access lists

type AccessRule struct {
	Directive string `json:"directive"` // allow | deny
	Address   string `json:"address"`   // CIDR, address, or "all"
}
type AccessUser struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"` // write-only
}
type AccessListIn struct {
	Name       string       `json:"name"`
	SatisfyAny bool         `json:"satisfy_any"`
	PassAuth   bool         `json:"pass_auth"`
	Rules      []AccessRule `json:"rules"`
	Users      []AccessUser `json:"users"`
}
type AccessListView struct {
	ID         int64        `json:"id"`
	Name       string       `json:"name"`
	SatisfyAny bool         `json:"satisfy_any"`
	PassAuth   bool         `json:"pass_auth"`
	Rules      []AccessRule `json:"rules"`
	Users      []AccessUser `json:"users"`
	HostCount  int          `json:"host_count"`
}

func (in *AccessListIn) Validate() error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return errors.New("a name is required")
	}
	if len(in.Rules) == 0 && len(in.Users) == 0 {
		return errors.New("an access list with no rules and no users would allow everyone, which is the same as not having one")
	}
	for i := range in.Rules {
		r := &in.Rules[i]
		r.Address = strings.TrimSpace(r.Address)
		if r.Directive != "allow" && r.Directive != "deny" {
			return fmt.Errorf("a rule must allow or deny, not %q", r.Directive)
		}
		if r.Address == "" {
			return errors.New("a rule needs an address, a range, or \"all\"")
		}
		// Checked HERE, because nginx checks it far too late. An address
		// it cannot parse is an [emerg] at config test, which fails the
		// apply -- and then every later apply, for every host, until
		// somebody works out that the error naming a generated file is
		// really about one rule in one access list. Proven in the lab:
		// "not-a-cidr" was accepted and broke the next apply.
		if r.Address != "all" {
			if _, _, err := net.ParseCIDR(r.Address); err != nil {
				if net.ParseIP(r.Address) == nil {
					return fmt.Errorf(
						"%q is not an address, a range, or \"all\". nginx would refuse it and "+
							"the refusal would arrive as a failed apply naming a generated "+
							"file, not this rule", r.Address)
				}
			}
		}
	}
	for _, u := range in.Users {
		if strings.TrimSpace(u.Username) == "" {
			return errors.New("a user needs a name")
		}
	}
	return nil
}

func (s *Store) AccessLists(ctx context.Context, tenant int64) ([]AccessListView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT a.id, a.name, a.satisfy_any, a.pass_auth,
		       (SELECT count(*) FROM proxy_host p WHERE p.access_list_id=a.id)
		FROM access_list a WHERE a.tenant_id=$1 ORDER BY a.name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessListView{}
	for rows.Next() {
		var v AccessListView
		if err := rows.Scan(&v.ID, &v.Name, &v.SatisfyAny, &v.PassAuth, &v.HostCount); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Rules, err = s.accessRules(ctx, out[i].ID); err != nil {
			return nil, err
		}
		if out[i].Users, err = s.accessUsers(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) accessRules(ctx context.Context, id int64) ([]AccessRule, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT directive, address FROM access_list_client WHERE access_list_id=$1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessRule{}
	for rows.Next() {
		var r AccessRule
		if err := rows.Scan(&r.Directive, &r.Address); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// accessUsers never selects the hash. A password that reaches the browser is a
// password that leaks, even to its owner.
func (s *Store) accessUsers(ctx context.Context, id int64) ([]AccessUser, error) {
	rows, err := s.Pool.Query(ctx,
		`SELECT username FROM access_list_auth WHERE access_list_id=$1 ORDER BY username`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessUser{}
	for rows.Next() {
		var u AccessUser
		if err := rows.Scan(&u.Username); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) SaveAccessList(ctx context.Context, tenant, id int64, in AccessListIn) (int64, error) {
	if err := in.Validate(); err != nil {
		return 0, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if id == 0 {
		if err := tx.QueryRow(ctx, `
			INSERT INTO access_list (tenant_id, name, satisfy_any, pass_auth)
			VALUES ($1,$2,$3,$4) RETURNING id`,
			tenant, in.Name, in.SatisfyAny, in.PassAuth).Scan(&id); err != nil {
			return 0, friendly(err)
		}
	} else {
		ct, err := tx.Exec(ctx, `
			UPDATE access_list SET name=$3, satisfy_any=$4, pass_auth=$5
			WHERE id=$1 AND tenant_id=$2`, id, tenant, in.Name, in.SatisfyAny, in.PassAuth)
		if err != nil {
			return 0, friendly(err)
		}
		if ct.RowsAffected() == 0 {
			return 0, ErrNotFound
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM access_list_client WHERE access_list_id=$1`, id); err != nil {
		return 0, err
	}
	for _, r := range in.Rules {
		if _, err := tx.Exec(ctx,
			`INSERT INTO access_list_client (access_list_id, directive, address) VALUES ($1,$2,$3)`,
			id, r.Directive, r.Address); err != nil {
			return 0, friendly(err)
		}
	}
	// Users are merged, not replaced: the form cannot send back a password it
	// was never given, so an untouched user must keep the one it has.
	for _, u := range in.Users {
		if u.Password == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO access_list_auth (access_list_id, username, password_hash)
			VALUES ($1,$2,$3)
			ON CONFLICT (access_list_id, username) DO UPDATE SET password_hash=EXCLUDED.password_hash`,
			id, u.Username, u.Password); err != nil {
			return 0, friendly(err)
		}
	}
	keep := make([]string, 0, len(in.Users))
	for _, u := range in.Users {
		keep = append(keep, u.Username)
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM access_list_auth WHERE access_list_id=$1 AND NOT (username = ANY($2))`,
		id, keep); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

func (s *Store) DeleteAccessList(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_host WHERE access_list_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("%d host(s) still use this access list", used)
	}
	ct, err := s.Pool.Exec(ctx, `DELETE FROM access_list WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ------------------------------------------------------------ certificates

type CertView struct {
	ID        int64    `json:"id"`
	NiceName  string   `json:"nice_name"`
	Provider  string   `json:"provider"`
	Domains   []string `json:"domain_names"`
	Issuer    string   `json:"issuer"`
	ExpiresOn *string  `json:"expires_on"`
	DaysLeft  *int     `json:"days_left"`
	State     string   `json:"state"`
	LastError string   `json:"last_error"`
	HostCount int      `json:"host_count"`
}

func (s *Store) Certificates(ctx context.Context, tenant int64) ([]CertView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT c.id, c.nice_name, c.provider, c.domain_names, c.issuer,
		       to_char(c.expires_on,'YYYY-MM-DD'),
		       CASE WHEN c.expires_on IS NULL THEN NULL
		            ELSE EXTRACT(day FROM c.expires_on - now())::int END,
		       c.state, c.last_error,
		       (SELECT count(*) FROM proxy_host p WHERE p.certificate_id=c.id)
		FROM certificate c WHERE c.tenant_id=$1
		ORDER BY c.expires_on NULLS LAST, c.nice_name`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertView{}
	for rows.Next() {
		var v CertView
		if err := rows.Scan(&v.ID, &v.NiceName, &v.Provider, &v.Domains, &v.Issuer,
			&v.ExpiresOn, &v.DaysLeft, &v.State, &v.LastError, &v.HostCount); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

type CertUpload struct {
	NiceName string `json:"nice_name"`
	CertPEM  string `json:"cert_pem"`
	ChainPEM string `json:"chain_pem"`
	KeyPEM   string `json:"key_pem"`
}

// UploadCertificate checks the material before storing it. A certificate that
// does not match its key, or that expired last year, fails at reload time on
// every node at once -- long after the person who uploaded it has moved on.
func (s *Store) UploadCertificate(ctx context.Context, tenant int64, in CertUpload) (int64, error) {
	block, _ := pem.Decode([]byte(in.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, errors.New("the certificate is not valid PEM; it should begin with -----BEGIN CERTIFICATE-----")
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, fmt.Errorf("the certificate could not be read: %w", err)
	}
	keyBlock, _ := pem.Decode([]byte(in.KeyPEM))
	if keyBlock == nil {
		return 0, errors.New("the private key is not valid PEM")
	}
	key, err := parseAnyKey(keyBlock.Bytes)
	if err != nil {
		return 0, fmt.Errorf("the private key could not be read: %w", err)
	}
	if !keyMatches(crt, key) {
		return 0, errors.New("this private key does not belong to this certificate")
	}
	if time.Now().After(crt.NotAfter) {
		return 0, fmt.Errorf("this certificate expired on %s", crt.NotAfter.Format("2 January 2006"))
	}
	names := crt.DNSNames
	if len(names) == 0 && crt.Subject.CommonName != "" {
		names = []string{crt.Subject.CommonName}
	}
	name := strings.TrimSpace(in.NiceName)
	if name == "" && len(names) > 0 {
		name = names[0]
	}
	sealedKey, serr := secrets.Seal(in.KeyPEM)
	if serr != nil {
		return 0, serr
	}
	var id int64
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO certificate (tenant_id, nice_name, provider, domain_names, cert_pem,
		                         chain_pem, key_ref, not_before, expires_on, serial, issuer, state)
		VALUES ($1,$2,'other',$3,$4,$5,$6,$7,$8,$9,$10,'issued') RETURNING id`,
		tenant, name, names, in.CertPEM, in.ChainPEM, sealedKey,
		crt.NotBefore, crt.NotAfter, crt.SerialNumber.String(),
		crt.Issuer.CommonName).Scan(&id)
	return id, friendly(err)
}

func parseAnyKey(der []byte) (any, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	return x509.ParseECPrivateKey(der)
}

func keyMatches(crt *x509.Certificate, key any) bool {
	switch pub := crt.PublicKey.(type) {
	case *rsa.PublicKey:
		k, ok := key.(*rsa.PrivateKey)
		return ok && k.PublicKey.Equal(pub)
	case *ecdsa.PublicKey:
		k, ok := key.(*ecdsa.PrivateKey)
		return ok && k.PublicKey.Equal(pub)
	}
	return false
}

func (s *Store) DeleteCertificate(ctx context.Context, tenant, id int64) error {
	var used int
	if err := s.Pool.QueryRow(ctx,
		`SELECT count(*) FROM proxy_host WHERE certificate_id=$1`, id).Scan(&used); err != nil {
		return err
	}
	if used > 0 {
		return fmt.Errorf("%d host(s) still use this certificate", used)
	}
	ct, err := s.Pool.Exec(ctx, `DELETE FROM certificate WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// -------------------------------------------- redirection / 404 / stream

type RedirectIn struct {
	Domains       []string `json:"domains"`
	Code          int      `json:"forward_http_code"`
	Scheme        string   `json:"forward_scheme"`
	Target        string   `json:"forward_domain_name"`
	PreservePath  bool     `json:"preserve_path"`
	CertificateID *int64   `json:"certificate_id"`
	SSLForced     bool     `json:"ssl_forced"`
	Enabled       bool     `json:"enabled"`
}
type RedirectView struct {
	ID int64 `json:"id"`
	RedirectIn
}

func (s *Store) Redirects(ctx context.Context, tenant int64) ([]RedirectView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, domains, forward_http_code, forward_scheme, forward_domain_name,
		       preserve_path, certificate_id, ssl_forced, enabled
		FROM redirection_host WHERE tenant_id=$1 ORDER BY domains[1]`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RedirectView{}
	for rows.Next() {
		var v RedirectView
		if err := rows.Scan(&v.ID, &v.Domains, &v.Code, &v.Scheme, &v.Target,
			&v.PreservePath, &v.CertificateID, &v.SSLForced, &v.Enabled); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) SaveRedirect(ctx context.Context, tenant, id int64, in RedirectIn) (int64, error) {
	if len(in.Domains) == 0 || strings.TrimSpace(in.Target) == "" {
		return 0, errors.New("a redirection needs at least one domain and a destination")
	}
	if in.Code == 0 {
		in.Code = 301
	}
	if in.Scheme == "" {
		in.Scheme = "auto"
	}
	if id == 0 {
		err := s.Pool.QueryRow(ctx, `
			INSERT INTO redirection_host (tenant_id, domains, forward_http_code, forward_scheme,
			       forward_domain_name, preserve_path, certificate_id, ssl_forced, enabled)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
			tenant, in.Domains, in.Code, in.Scheme, in.Target, in.PreservePath,
			in.CertificateID, in.SSLForced, in.Enabled).Scan(&id)
		return id, friendly(err)
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE redirection_host SET domains=$3, forward_http_code=$4, forward_scheme=$5,
		       forward_domain_name=$6, preserve_path=$7, certificate_id=$8, ssl_forced=$9, enabled=$10
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, in.Domains, in.Code, in.Scheme, in.Target, in.PreservePath,
		in.CertificateID, in.SSLForced, in.Enabled)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteRedirect(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM redirection_host WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

type StreamIn struct {
	IncomingPort  int    `json:"incoming_port"`
	ForwardHost   string `json:"forwarding_host"`
	ForwardPort   int    `json:"forwarding_port"`
	TCP           bool   `json:"tcp_forwarding"`
	UDP           bool   `json:"udp_forwarding"`
	CertificateID *int64 `json:"certificate_id"`
	Enabled       bool   `json:"enabled"`
}
type StreamView struct {
	ID int64 `json:"id"`
	StreamIn
}

func (s *Store) Streams(ctx context.Context, tenant int64) ([]StreamView, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, incoming_port, forwarding_host, forwarding_port,
		       tcp_forwarding, udp_forwarding, certificate_id, enabled
		FROM stream_host WHERE tenant_id=$1 ORDER BY incoming_port`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StreamView{}
	for rows.Next() {
		var v StreamView
		if err := rows.Scan(&v.ID, &v.IncomingPort, &v.ForwardHost, &v.ForwardPort,
			&v.TCP, &v.UDP, &v.CertificateID, &v.Enabled); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) SaveStream(ctx context.Context, tenant, id int64, in StreamIn) (int64, error) {
	if !in.TCP && !in.UDP {
		return 0, errors.New("a stream must forward TCP, UDP, or both")
	}
	if in.IncomingPort < 1 || in.IncomingPort > 65535 || in.ForwardPort < 1 || in.ForwardPort > 65535 {
		return 0, errors.New("ports must be between 1 and 65535")
	}
	if strings.TrimSpace(in.ForwardHost) == "" {
		return 0, errors.New("a stream needs a destination host")
	}
	if id == 0 {
		err := s.Pool.QueryRow(ctx, `
			INSERT INTO stream_host (tenant_id, incoming_port, forwarding_host, forwarding_port,
			       tcp_forwarding, udp_forwarding, certificate_id, enabled)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
			tenant, in.IncomingPort, in.ForwardHost, in.ForwardPort,
			in.TCP, in.UDP, in.CertificateID, in.Enabled).Scan(&id)
		return id, friendly(err)
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE stream_host SET incoming_port=$3, forwarding_host=$4, forwarding_port=$5,
		       tcp_forwarding=$6, udp_forwarding=$7, certificate_id=$8, enabled=$9
		WHERE id=$1 AND tenant_id=$2`,
		id, tenant, in.IncomingPort, in.ForwardHost, in.ForwardPort,
		in.TCP, in.UDP, in.CertificateID, in.Enabled)
	if err != nil {
		return 0, friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return 0, ErrNotFound
	}
	return id, nil
}

func (s *Store) DeleteStream(ctx context.Context, tenant, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM stream_host WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------- audit

type AuditEntry struct {
	// The cursor the panel sends back to ask for the next page.
	ID     int64  `json:"id"`
	At     string `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Object string `json:"object"`
	Detail string `json:"detail"`
}

func (s *Store) Audit(ctx context.Context, tenant int64, limit int, beforeID int64) ([]AuditEntry, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, to_char(created_at,'YYYY-MM-DD HH24:MI:SS'), actor, action,
		       object_type||' #'||object_id,
		       coalesce(after->>'detail','')
		FROM audit_log
		WHERE tenant_id=$1 AND ($3 = 0 OR id < $3)
		ORDER BY id DESC LIMIT $2`, tenant, limit, beforeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Object, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordAudit never fails a request. A write that succeeded but could not be
// logged is still a write; losing the request over the log entry would be the
// worse outcome. The actor is recorded by name, not by id, so the entry stays
// readable after the account is deleted.
func (s *Store) RecordAudit(ctx context.Context, tenant int64, actor, actorType,
	action, objType string, objID int64, detail string) {
	_, _ = s.Pool.Exec(ctx, `
		INSERT INTO audit_log (tenant_id, actor, actor_type, action, object_type, object_id, after)
		VALUES ($1,$2,$3,$4,$5,$6,jsonb_build_object('detail',$7::text))`,
		tenant, actor, actorType, action, objType, strconv.FormatInt(objID, 10), detail)
}
