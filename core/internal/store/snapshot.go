package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// configTables is exactly what a cancel puts back, parents first.
//
// The order is the insert order; deletes run in reverse. It is written
// out rather than discovered, because getting it wrong means either a
// foreign key failure or, far worse, a silent partial restore — and a
// list that is checked by a human reading it is safer than one derived
// from a rule nobody re-reads.
//
// scope is how a row is tied to a tenant. Child tables have no
// tenant_id of their own and are reached through their parent.
//
// columns, when set, means the row is NOT replaced: only these columns
// are put back, and the rest of the row is left exactly as it is. One
// table needs that, for a reason worth writing down. See
// tenantSettingConfigColumns.
var configTables = []struct {
	Name    string
	Scope   string
	Columns []string
}{
	{"upstream", "tenant_id = $1", nil},
	{"upstream_server", "upstream_id IN (SELECT id FROM upstream WHERE tenant_id = $1)", nil},
	{"cache_profile", "tenant_id = $1", nil},
	{"waf_profile", "tenant_id = $1", nil},
	{"certificate", "tenant_id = $1", nil},
	{"client_ca", "tenant_id = $1", nil},
	{"dns_provider", "tenant_id = $1", nil},
	{"access_list", "tenant_id = $1", nil},
	{"access_list_auth", "access_list_id IN (SELECT id FROM access_list WHERE tenant_id = $1)", nil},
	{"access_list_client", "access_list_id IN (SELECT id FROM access_list WHERE tenant_id = $1)", nil},
	{"proxy_host", "tenant_id = $1", nil},
	{"proxy_host_location", "proxy_host_id IN (SELECT id FROM proxy_host WHERE tenant_id = $1)", nil},
	{"proxy_host_location_backend", "location_id IN (SELECT l.id FROM proxy_host_location l JOIN proxy_host h ON h.id = l.proxy_host_id WHERE h.tenant_id = $1)", nil},
	{"placement", "proxy_host_id IN (SELECT id FROM proxy_host WHERE tenant_id = $1)", nil},
	// Per-host WAF intent. It was missing, and the omission did not
	// merely fail to restore it: proxy_host.id is ON DELETE CASCADE
	// from here, so the restore deleted proxy_host, took every
	// waf_policy row with it, put the hosts back and left the rows
	// gone. Not the old value, not the new one -- no row. A host with
	// no waf_profile then resolves to mode "inactive", which is the
	// deliberate default for a host nobody has configured and a silent
	// downgrade for one somebody has. anti_bot and schema_validation
	// have no profile to fall back to at all.
	{"waf_policy", "proxy_host_id IN (SELECT id FROM proxy_host WHERE tenant_id = $1)", nil},

	// Per-host traffic limits, and the same omission as waf_policy
	// directly above: PRIMARY KEY proxy_host_id, ON DELETE CASCADE, and
	// not in this list -- so a cancel deleted proxy_host, took every
	// host_traffic row with it, restored the hosts and left the limits
	// gone. Unlike waf_policy there is no profile to fall back to:
	// max_connections, connections_per_ip, rate_kbps and the request
	// limits simply stop existing, and every one of them reads 0, which
	// the schema defines as "no limit". A cancel therefore removed the
	// connection and rate limits from every host at once, and the only
	// visible sign was a screen showing them switched off.
	{"host_traffic", "proxy_host_id IN (SELECT id FROM proxy_host WHERE tenant_id = $1)", nil},

	// Where somebody dragged the boxes on the flow screen. Keyed by host
	// exactly like placement, which is restored, and arranged by hand --
	// so a cancel that wiped it would be throwing away work somebody did,
	// not a derived value the product can recompute.
	{"flow_layout", "proxy_host_id IN (SELECT id FROM proxy_host WHERE tenant_id = $1)", nil},
	{"waf_exception", "tenant_id = $1", nil},
	{"redirection_host", "tenant_id = $1", nil},
	{"stream_host", "tenant_id = $1", nil},
	{"dead_host", "tenant_id = $1", nil},
	{"tenant_setting", "tenant_id = $1", tenantSettingConfigColumns},
	{"setting", "tenant_id = $1", nil},
	{"crowdsec_muted_origin", "tenant_id = $1", nil},
	{"blocklist_source", "tenant_id = $1", nil},
	{"geoip_source", "tenant_id = $1", nil},
}

// tenantSettingConfigColumns is the part of tenant_setting that a cancel
// may put back: the columns that reach the rendered configuration.
//
// The rest of that row is not configuration at all. It is how the
// installation is set up -- where events are forwarded, whether
// certificates are issued, whether the status page is on -- and none of
// it is rendered into nginx or waits on an apply.
//
// Restoring the whole row cost eighteen and a half hours of silence.
// Someone edited a proxy host, thought better of it, and pressed
// Discard changes. The snapshot went back verbatim, siem_enabled with
// it, and because the snapshot predated the day forwarding was switched
// on, forwarding went off. Eight seconds later the feed stopped. Nothing
// failed: a cancel had succeeded, and the panel's own wording -- discard
// every change made since the last apply -- was literally true. It is
// read as "discard my host edit", because that is what the operator
// just did.
//
// The worse case is not the feed. global_allowlist and trusted_proxies
// ARE in this list, because they render, so a cancel still reverts them
// -- which is correct, and is why tightening an allowlist and then
// cancelling an unrelated host edit still needs to be understood as one
// operation. Taking SIEM, ACME and the status page out of a cancel's
// reach does not make that safe; it stops the unrelated half.
var tenantSettingConfigColumns = []string{
	"geoip_database",
	"geoip_sha256",
	"geoip_updated_at",
	"global_allowlist",
	"trusted_proxies",
	"waf_fail_mode",
	"waf_fail_open_ms",
}

// Deliberately NOT restored, and worth saying why:
//
//   node                     the fleet itself. Reverting which proxies
//                            exist could orphan a running agent, and it
//                            is not what "undo my edit" means.
//
// placement IS restored, and leaving it out was a bug worth recording:
// deleting proxy_host cascades to placement, so a discard removed every
// host-to-proxy assignment and never put one back. Nothing rendered,
// every per-host column went blank, and the plan reported nothing to
// apply because there was nothing placed to compare. Excluding a table
// while deleting its parent is the worst of both worlds.
//   geoip_database           a fetched artefact, tens of megabytes, and
//                            not something anyone edits.
//   app_user, api_token,     credentials. An undo that silently removed
//   acme_account,            a colleague's account, or restored a
//   webauthn_credential      password someone had just changed, would be
//                            a security problem wearing a convenience
//                            label.
//   audit_log, waf_event,    history. It happened; it does not get undone.
//   config_revision, metrics
//   notification_target,     operational wiring, not rendered config.
//   smtp_settings, backup_*

func tableNames() []string {
	out := make([]string, 0, len(configTables))
	for _, t := range configTables {
		out = append(out, t.Name)
	}
	return out
}

// SnapshotConfig records the configuration as it stands.
func (s *Store) SnapshotConfig(ctx context.Context, tenant int64, rev int64) error {
	out := map[string]json.RawMessage{}
	for _, t := range configTables {
		var raw []byte
		q := fmt.Sprintf(
			`SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) FROM %s x WHERE %s`,
			t.Name, t.Scope)
		if err := s.Pool.QueryRow(ctx, q, tenant).Scan(&raw); err != nil {
			return fmt.Errorf("snapshot %s: %w", t.Name, err)
		}
		out[t.Name] = raw
	}
	blob, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO config_snapshot (tenant_id, revision_id, taken_at, data)
		VALUES ($1,$2, now(), $3)
		ON CONFLICT (tenant_id) DO UPDATE
		  SET revision_id=$2, taken_at=now(), data=$3`, tenant, rev, blob)
	return err
}

type SnapshotInfo struct {
	Present    bool   `json:"present"`
	RevisionID *int64 `json:"revision_id,omitempty"`
	TakenAt    string `json:"taken_at,omitempty"`
}

func (s *Store) SnapshotInfo(ctx context.Context, tenant int64) SnapshotInfo {
	var i SnapshotInfo
	err := s.Pool.QueryRow(ctx, `
		SELECT revision_id, to_char(taken_at,'YYYY-MM-DD HH24:MI:SS')
		FROM config_snapshot WHERE tenant_id=$1`, tenant).Scan(&i.RevisionID, &i.TakenAt)
	i.Present = err == nil
	return i
}

// RestoreConfig puts the snapshot back, all of it or none of it.
//
// One transaction: a cancel that half-worked would leave a
// configuration nobody wrote, which is worse than the pending changes
// it was trying to discard.
func (s *Store) RestoreConfig(ctx context.Context, tenant int64) (int, error) {
	var blob []byte
	if err := s.Pool.QueryRow(ctx,
		`SELECT data FROM config_snapshot WHERE tenant_id=$1`, tenant).Scan(&blob); err != nil {
		return 0, fmt.Errorf("there is no snapshot to go back to: one is taken at every apply")
	}
	var in map[string]json.RawMessage
	if err := json.Unmarshal(blob, &in); err != nil {
		return 0, err
	}

	// A snapshot taken before a table joined configTables has no key for
	// it -- not an empty list, no key at all. Deleting those rows and
	// putting nothing back is how waf_policy was lost, so they are held
	// here and written again afterwards.
	//
	// Held, not reverted: a snapshot that never knew about a table cannot
	// say what it used to contain. Once one apply has run on this version
	// the key is there and the rows are restored properly, like any other
	// table. This is the upgrade path, not the steady state.
	kept := map[string]json.RawMessage{}
	for _, ct := range configTables {
		if len(ct.Columns) > 0 {
			continue // updated in place; nothing is deleted
		}
		if _, ok := in[ct.Name]; ok {
			continue
		}
		var raw []byte
		q := fmt.Sprintf(
			`SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) FROM %s x WHERE %s`,
			ct.Name, ct.Scope)
		if err := s.Pool.QueryRow(ctx, q, tenant).Scan(&raw); err != nil {
			return 0, fmt.Errorf("holding %s: %w", ct.Name, err)
		}
		if len(raw) > 0 && string(raw) != "[]" {
			kept[ct.Name] = raw
		}
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	// Children first, so nothing is deleted while something still
	// points at it.
	for i := len(configTables) - 1; i >= 0; i-- {
		t := configTables[i]
		// A column-scoped table is updated in place below, never
		// emptied: deleting the row would take the settings that are
		// not configuration with it, which is the whole defect.
		if len(t.Columns) > 0 {
			continue
		}
		q := fmt.Sprintf(`DELETE FROM %s x WHERE %s`, t.Name, t.Scope)
		if _, err := tx.Exec(ctx, q, tenant); err != nil {
			return 0, fmt.Errorf("clearing %s: %w", t.Name, err)
		}
	}

	rows := 0
	for _, t := range configTables {
		raw, ok := in[t.Name]
		if !ok || len(raw) == 0 || string(raw) == "[]" || string(raw) == "null" {
			continue
		}
		// Column-scoped: put back only what renders, and leave the
		// rest of the row alone. The snapshot blob is unchanged, so
		// one taken before this existed restores correctly too -- it
		// holds every column either way and this reads the subset.
		if len(t.Columns) > 0 {
			set := make([]string, 0, len(t.Columns))
			for _, c := range t.Columns {
				set = append(set, fmt.Sprintf("%s=s.%s", c, c))
			}
			q := fmt.Sprintf(
				`UPDATE %s x SET %s
				 FROM jsonb_populate_recordset(null::%s, $2) s
				 WHERE x.tenant_id = $1 AND s.tenant_id = $1`,
				t.Name, strings.Join(set, ", "), t.Name)
			tag, err := tx.Exec(ctx, q, tenant, raw)
			if err != nil {
				return 0, fmt.Errorf("restoring %s: %w", t.Name, err)
			}
			rows += int(tag.RowsAffected())
			continue
		}
		// By name, not by position: a migration that adds a column
		// between the snapshot and the restore must not shift every
		// value one to the left.
		q := fmt.Sprintf(
			`INSERT INTO %s SELECT * FROM jsonb_populate_recordset(null::%s, $1)`,
			t.Name, t.Name)
		tag, err := tx.Exec(ctx, q, raw)
		if err != nil {
			return 0, fmt.Errorf("restoring %s: %w", t.Name, err)
		}
		rows += int(tag.RowsAffected())
	}

	// The held-back rows, in configTables order so a parent is written
	// before anything pointing at it.
	for _, ct := range configTables {
		raw, ok := kept[ct.Name]
		if !ok {
			continue
		}
		q := fmt.Sprintf(
			`INSERT INTO %s SELECT * FROM jsonb_populate_recordset(null::%s, $1)`,
			ct.Name, ct.Name)
		tag, err := tx.Exec(ctx, q, raw)
		if err != nil {
			return 0, fmt.Errorf("putting %s back: %w", ct.Name, err)
		}
		rows += int(tag.RowsAffected())
	}

	// Sequences, or the next insert collides with a restored id.
	//
	// Two steps on purpose. pg_get_serial_sequence RAISES on a table
	// with no such column rather than returning null, and SQL gives no
	// guarantee that a WHERE clause filters rows before evaluating the
	// other expressions in it — so asking "which of these tables have
	// a sequence on id" in one statement still evaluated it for the
	// tables that have no id at all, and one raised error aborts the
	// whole transaction. The catalogue question is asked first, on its
	// own, and only then is each sequence touched.
	rows2, qerr := tx.Query(ctx, `
		SELECT table_name FROM information_schema.columns
		WHERE table_schema='public' AND column_name='id' AND table_name = ANY($1)`,
		tableNames())
	if qerr != nil {
		return 0, qerr
	}
	var withID []string
	for rows2.Next() {
		var n string
		if err := rows2.Scan(&n); err != nil {
			rows2.Close()
			return 0, err
		}
		withID = append(withID, n)
	}
	rows2.Close()
	if err := rows2.Err(); err != nil {
		return 0, err
	}
	for _, n := range withID {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`
			SELECT setval(s, GREATEST(coalesce((SELECT max(id) FROM %s), 1), 1))
			FROM pg_get_serial_sequence('public.%s','id') AS s
			WHERE s IS NOT NULL`, n, n)); err != nil {
			return 0, fmt.Errorf("resetting the sequence on %s: %w", n, err)
		}
	}

	// Re-link the history.
	//
	// waf_event.proxy_host_id is ON DELETE SET NULL, so deleting the
	// hosts to restore them severed every stored attack from the site
	// it was aimed at — 3,609 of them, in the installation where this
	// was found. The events were still there and every per-site
	// figure read zero, which is the worst shape for a bug: the data
	// is intact and every screen quietly lies about it.
	//
	// Matched on the name the request carried, which is what the
	// insert path matches on too. A name that belongs to no host —
	// the local probe, a bare address — stays unlinked, correctly.
	if _, err := tx.Exec(ctx, `
		UPDATE waf_event e SET proxy_host_id = h.id
		FROM proxy_host h
		WHERE e.tenant_id = $1 AND e.proxy_host_id IS NULL
		  AND h.tenant_id = $1 AND e.host = ANY(h.domains)`, tenant); err != nil {
		return 0, fmt.Errorf("re-linking stored events: %w", err)
	}

	// The daily rollup is NOT NULL with ON DELETE CASCADE, so deleting
	// the hosts deleted it outright rather than merely unlinking it.
	// It is a summary of waf_event and nothing else, so it is derived
	// again here — otherwise every per-site chart reads zero for ever
	// while the events that would fill it sit untouched.
	if _, err := tx.Exec(ctx, `
		INSERT INTO waf_daily (tenant_id, day, proxy_host_id, blocked, detected)
		SELECT e.tenant_id, (e.at AT TIME ZONE 'UTC')::date, e.proxy_host_id,
		       count(*) FILTER (WHERE e.action = 'Prevent'),
		       count(*) FILTER (WHERE e.action <> 'Prevent')
		FROM waf_event e
		WHERE e.tenant_id = $1 AND e.proxy_host_id IS NOT NULL AND NOT e.internal
		GROUP BY 1, 2, 3
		ON CONFLICT (tenant_id, day, proxy_host_id) DO UPDATE
		  SET blocked = EXCLUDED.blocked, detected = EXCLUDED.detected`,
		tenant); err != nil {
		return 0, fmt.Errorf("rebuilding the daily rollup: %w", err)
	}

	// A restored configuration in which enabled hosts serve from
	// nowhere is not a configuration anybody had. Checked inside the
	// transaction, so a mistake of this shape rolls back instead of
	// quietly emptying the fleet.
	var orphaned int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM proxy_host h
		WHERE h.tenant_id = $1 AND h.enabled
		  AND NOT EXISTS (SELECT 1 FROM placement p WHERE p.proxy_host_id = h.id)
		  AND EXISTS (SELECT 1 FROM node n WHERE n.tenant_id = $1 AND n.enabled)`,
		tenant).Scan(&orphaned); err != nil {
		return 0, err
	}
	if orphaned > 0 {
		return 0, fmt.Errorf(
			"refusing to restore: %d enabled site%s would be left assigned to no "+
				"proxy, which would stop them being served at all",
			orphaned, map[bool]string{true: "", false: "s"}[orphaned == 1])
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return rows, nil
}
