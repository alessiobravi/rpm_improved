package store

import (
	"context"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/secrets"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// LoadRedirections and the loaders below fill parts of the bundle nothing
// was filling. The API stored these from the day it existed and the renderer
// has always known how to emit them; without this they were rows nobody
// could reach -- the same gap certificates and access lists had.
//
// They are rendered on EVERY node rather than per placement. A redirection
// and a stream have no placement of their own, and a name that redirects on
// one proxy but not another is a coin flip for the visitor.
func (s *Store) LoadRedirections(ctx context.Context, tenant int64) ([]model.RedirectionHost, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT r.id, r.domains, r.forward_http_code, r.forward_scheme,
		       r.forward_domain_name, r.preserve_path, r.ssl_forced,
		       r.http2_support, r.hsts_enabled, r.hsts_subdomains,
		       r.block_exploits, r.advanced_config, r.enabled,
		       c.id, c.nice_name, c.cert_pem, c.chain_pem, c.key_ref
		FROM redirection_host r
		LEFT JOIN certificate c ON c.id = r.certificate_id
		WHERE r.tenant_id=$1 AND r.enabled ORDER BY r.id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.RedirectionHost{}
	for rows.Next() {
		var r model.RedirectionHost
		var cid *int64
		var cname, cpem, cchain, ckey *string
		if err := rows.Scan(&r.ID, &r.Domains, &r.ForwardHTTPCode, &r.ForwardScheme,
			&r.ForwardDomainName, &r.PreservePath, &r.SSLForced, &r.HTTP2,
			&r.HSTS, &r.HSTSSubdomains, &r.BlockExploits, &r.AdvancedConfig,
			&r.Enabled, &cid, &cname, &cpem, &cchain, &ckey); err != nil {
			return nil, err
		}
		if cid != nil && deref2(cpem) != "" && deref2(ckey) != "" {
			full := deref2(cpem)
			if ch := deref2(cchain); ch != "" {
				full += "\n" + ch
			}
			// Same rule as proxy hosts: a key we cannot open is a fault,
			// not a configuration state. Returning "" here dropped TLS
			// from a redirect that is supposed to have it, silently.
			key, oerr := secrets.Open(deref2(ckey))
			if oerr != nil {
				return nil, fmt.Errorf(
					"certificate %d (%s) is stored encrypted and could not be decrypted; "+
						"check DATA_ENCRYPTION_KEY", *cid, deref2(cname))
			}
			r.Certificate = &model.Certificate{
				ID: *cid, NiceName: deref2(cname),
				FullChainPEM: full, KeyPEM: key,
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) LoadDeadHosts(ctx context.Context, tenant int64) ([]model.DeadHost, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, domains, ssl_forced, http2_support, hsts_enabled,
		       hsts_subdomains, advanced_config, enabled
		FROM dead_host WHERE tenant_id=$1 AND enabled ORDER BY id`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DeadHost{}
	for rows.Next() {
		var d model.DeadHost
		if err := rows.Scan(&d.ID, &d.Domains, &d.SSLForced, &d.HTTP2,
			&d.HSTS, &d.HSTSSubdomains, &d.AdvancedConfig, &d.Enabled); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) LoadStreams(ctx context.Context, tenant int64) ([]model.StreamHost, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, incoming_port, forwarding_host, forwarding_port,
		       tcp_forwarding, udp_forwarding, enabled
		FROM stream_host WHERE tenant_id=$1 AND enabled ORDER BY incoming_port`, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.StreamHost{}
	for rows.Next() {
		var st model.StreamHost
		if err := rows.Scan(&st.ID, &st.IncomingPort, &st.ForwardingHost,
			&st.ForwardingPort, &st.TCP, &st.UDP, &st.Enabled); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}
