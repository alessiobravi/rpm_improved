package store

import "context"

// LiveRevision reports the newest revision that actually went live, with the
// fleet digest that was rendered for it.
//
// The digest is the one computed BEFORE the revision number is stamped in, so
// two renders of an unchanged configuration produce the same string. That is
// what makes "is there anything to apply?" answerable without applying.
func (s *Store) LiveRevision(ctx context.Context, tenantID int64) (int64, string, error) {
	var id int64
	var sha string
	err := s.Pool.QueryRow(ctx, `
		SELECT id, rendered_sha FROM config_revision
		WHERE tenant_id=$1 AND state='live'
		ORDER BY id DESC LIMIT 1`, tenantID).Scan(&id, &sha)
	if err != nil {
		// No live revision yet: everything is pending, which is correct for
		// a fleet that has never been applied.
		return 0, "", nil
	}
	return id, sha, nil
}

// IntentFingerprints returns, per node, the per-host fingerprint recorded at
// the last apply. Comparing a fresh render against these says which hosts
// would actually change, rather than only that something would.
func (s *Store) IntentFingerprints(ctx context.Context, tenantID int64) (map[int64]map[int64]string, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT p.node_id, p.proxy_host_id, p.intent_fingerprint
		FROM placement p JOIN node n ON n.id = p.node_id
		WHERE n.tenant_id=$1 AND p.intent_fingerprint <> ''`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[int64]string{}
	for rows.Next() {
		var node, host int64
		var fp string
		if err := rows.Scan(&node, &host, &fp); err != nil {
			return nil, err
		}
		if out[node] == nil {
			out[node] = map[int64]string{}
		}
		out[node][host] = fp
	}
	return out, rows.Err()
}
