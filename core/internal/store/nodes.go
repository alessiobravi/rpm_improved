package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Adding and removing proxy frontends.
//
// Until this existed a node reached the fleet only through an INSERT
// somebody wrote by hand against the production database, which is not
// an interface -- it is the absence of one, and it meant the headline
// "multi-node from day one" had no route a reader could follow.

type NodeIn struct {
	Name     string `json:"name"`
	AgentURL string `json:"agent_url"`
	Enabled  bool   `json:"enabled"`
}

// validate is deliberately strict about the URL. A frontend that is
// enrolled with an address nobody can reach looks correct on the screen
// and fails at the next apply, which is the worst moment to find out.
// ValidateAddress checks only the agent URL, for the wizard's test
// button, which has an address before it has anything else.
func (in *NodeIn) ValidateAddress() error {
	in.AgentURL = strings.TrimSpace(in.AgentURL)
	if in.AgentURL == "" {
		return errors.New("a proxy needs the address of its agent, like https://edge-2.example.net:9443")
	}
	u, err := url.Parse(in.AgentURL)
	if err != nil {
		return fmt.Errorf("%q is not a URL: %w", in.AgentURL, err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("the agent address must start with http:// or https://, not %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("the agent address has no host")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("the agent address should be the root of the agent, not %q", u.Path)
	}
	return refuseLinkLocal(u.Hostname())
}

// refuseLinkLocal keeps this out of the one place an operator-supplied
// URL turns into a weapon.
//
// The control plane fetches whatever address it is given -- that is the
// feature, and a fleet is full of private addresses, so refusing
// RFC1918 would refuse most real deployments. Link-local is different:
// no agent lives at 169.254.0.0/16, and 169.254.169.254 is the cloud
// metadata endpoint on every major provider. An operator account that
// can add a frontend should not also be a way to read instance
// credentials from the host this runs on.
func refuseLinkLocal(host string) error {
	ips := []net.IP{}
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		// A name can point at link-local too, so it is resolved rather
		// than trusted. A name that does not resolve is left alone: the
		// request will fail honestly in a moment anyway.
		resolved, err := net.LookupIP(host)
		if err != nil {
			return nil
		}
		ips = resolved
	}
	for _, ip := range ips {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf(
				"%s is a link-local address; an agent is never there, and that range "+
					"includes the cloud metadata endpoint", ip)
		}
	}
	return nil
}

func (in *NodeIn) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	in.AgentURL = strings.TrimSpace(in.AgentURL)

	if in.Name == "" {
		return errors.New("a proxy needs a name")
	}
	if len(in.Name) > 64 {
		return errors.New("that name is longer than 64 characters")
	}
	if in.AgentURL == "" {
		return errors.New("a proxy needs the address of its agent, like https://edge-2.example.net:9443")
	}
	u, err := url.Parse(in.AgentURL)
	if err != nil {
		return fmt.Errorf("%q is not a URL: %w", in.AgentURL, err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return fmt.Errorf("the agent address must start with http:// or https://, not %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("the agent address has no host")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("the agent address should be the root of the agent, not %q", u.Path)
	}
	return refuseLinkLocal(u.Hostname())
}

func (s *Store) CreateNode(ctx context.Context, tenant int64, in NodeIn) (int64, error) {
	if err := in.validate(); err != nil {
		return 0, err
	}
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO node (tenant_id, name, agent_url, enabled)
		VALUES ($1,$2,$3,$4) RETURNING id`,
		tenant, in.Name, in.AgentURL, in.Enabled).Scan(&id)
	if err != nil {
		return 0, friendly(err)
	}
	return id, nil
}

func (s *Store) UpdateNode(ctx context.Context, tenant, id int64, in NodeIn) error {
	if err := in.validate(); err != nil {
		return err
	}
	ct, err := s.Pool.Exec(ctx, `
		UPDATE node SET name=$3, agent_url=$4, enabled=$5
		WHERE id=$1 AND tenant_id=$2`, id, tenant, in.Name, in.AgentURL, in.Enabled)
	if err != nil {
		return friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteNode refuses while sites are still placed on it. Removing the
// node would orphan those placements and the sites would quietly stop
// being served by anything -- a deletion that takes traffic down is not
// a deletion somebody expects.
func (s *Store) DeleteNode(ctx context.Context, tenant, id int64) error {
	var placed int
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*) FROM placement p
		JOIN proxy_host ph ON ph.id = p.proxy_host_id
		WHERE p.node_id=$1 AND ph.tenant_id=$2`, id, tenant).Scan(&placed); err != nil {
		return friendly(err)
	}
	if placed > 0 {
		return fmt.Errorf(
			"%d site(s) are still served by this proxy; move them to another one first", placed)
	}
	ct, err := s.Pool.Exec(ctx, `DELETE FROM node WHERE id=$1 AND tenant_id=$2`, id, tenant)
	if err != nil {
		return friendly(err)
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
