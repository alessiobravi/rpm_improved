package store

import (
	"context"
	"strconv"
)

// HistoryEvent is one thing that happened to a host.
type HistoryEvent struct {
	At     string `json:"at"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Detail string `json:"detail"`
	Kind   string `json:"kind"` // config | certificate | protection | lifecycle
}

// HostHistory returns what has happened to one host, newest first.
//
// Built from the audit log, which records the change and who made it.
// It deliberately does NOT claim which revision carried each change: the
// audit log does not record that, and inferring it from "the next
// revision after this timestamp" would be a guess printed as a fact on
// a page people use to explain outages.
func (s *Store) HostHistory(ctx context.Context, tenant, hostID int64, limit int) ([]HistoryEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT to_char(a.created_at,'YYYY-MM-DD HH24:MI:SS'), a.actor, a.action,
		       coalesce(a.after->>'detail','')
		FROM audit_log a
		WHERE a.tenant_id = $1
		  AND (
		    (a.object_type = 'proxy_host' AND a.object_id = $2)
		    OR (a.object_type = 'certificate' AND a.object_id IN (
		          SELECT certificate_id::text FROM proxy_host
		          WHERE id = $3 AND certificate_id IS NOT NULL))
		  )
		ORDER BY a.created_at DESC LIMIT $4`,
		tenant, strconv.FormatInt(hostID, 10), hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HistoryEvent{}
	for rows.Next() {
		var e HistoryEvent
		if err := rows.Scan(&e.At, &e.Actor, &e.Action, &e.Detail); err != nil {
			return nil, err
		}
		e.Kind = kindOf(e.Action)
		out = append(out, e)
	}
	return out, rows.Err()
}

// kindOf groups an action so the timeline can colour it. Anything
// unrecognised is "config" rather than guessed at.
func kindOf(action string) string {
	switch action {
	case "certificate.request", "certificate.renew", "certificate.upload", "certificate.delete":
		return "certificate"
	case "host.create", "host.delete":
		return "lifecycle"
	// profile.attach, host.protection and exception.create were here and
	// none of the three has ever been emitted: the timeline coloured
	// protection changes as plain "config" and looked like it worked,
	// because the default is a real answer rather than an error.
	//
	// The same defect as the Wazuh rule that matched exception.create,
	// in a different file, for a different reader. A name that looks
	// like a contract and is only a literal.
	// host.attack_rate belonged here by its name and not by its nature:
	// it is a NOTIFICATION kind, not an audit action, so it never
	// reaches this switch. Adding it while fixing three other invented
	// names was the same mistake one line further on; the vocabulary
	// test caught it.
	case "exception.save", "exception.delete",
		"profile.save", "profile.update", "profile.delete",
		"preset.set":
		return "protection"
	default:
		return "config"
	}
}
