package store

import (
	"context"
	"encoding/json"
)

// FlowLayout is where the diagram's nodes have been dragged to, keyed
// by the node ids the interface assigns. An empty result is the
// normal case and means "wherever the layout puts them".
func (s *Store) FlowLayout(ctx context.Context, tenant, hostID int64) (json.RawMessage, error) {
	var raw []byte
	// Joined through the host so a layout cannot be read across
	// tenants by guessing an id.
	err := s.Pool.QueryRow(ctx, `
		SELECT l.nodes FROM flow_layout l
		JOIN proxy_host h ON h.id = l.proxy_host_id
		WHERE l.proxy_host_id=$1 AND h.tenant_id=$2`, hostID, tenant).Scan(&raw)
	if err != nil {
		return json.RawMessage("{}"), nil
	}
	return json.RawMessage(raw), nil
}

// SaveFlowLayout stores an arrangement, or clears it when given an
// empty one — which is what "Redraw" sends, so the row does not
// linger holding an empty object.
func (s *Store) SaveFlowLayout(ctx context.Context, tenant, hostID int64, nodes json.RawMessage, who string) error {
	var owned bool
	if err := s.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM proxy_host WHERE id=$1 AND tenant_id=$2)`,
		hostID, tenant).Scan(&owned); err != nil || !owned {
		if err != nil {
			return err
		}
		return ErrNotFound
	}
	if len(nodes) == 0 || string(nodes) == "{}" || string(nodes) == "null" {
		_, err := s.Pool.Exec(ctx, `DELETE FROM flow_layout WHERE proxy_host_id=$1`, hostID)
		return err
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO flow_layout (proxy_host_id, nodes, updated_by)
		VALUES ($1,$2,$3)
		ON CONFLICT (proxy_host_id) DO UPDATE
		  SET nodes=EXCLUDED.nodes, updated_by=EXCLUDED.updated_by, updated_at=now()`,
		hostID, []byte(nodes), who)
	return err
}
