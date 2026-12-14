package service

import (
	"context"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
	"log/slog"
	"sort"
)

// PlanChange is one thing an apply would do.
type PlanChange struct {
	Node string `json:"node"`
	Host string `json:"host"`
	Kind string `json:"kind"` // added | changed | removed
}

// PlanResult answers "is there anything to apply, and what?"
type PlanResult struct {
	Pending      bool         `json:"pending"`
	Digest       string       `json:"digest"`
	LiveRevision int64        `json:"live_revision"`
	LiveDigest   string       `json:"live_digest"`
	Changes      []PlanChange `json:"changes"`
	Note         string       `json:"note,omitempty"`
	// Edits is what was changed since the live revision, so the
	// dialog can say what it is applying rather than only how many
	// sites differ.
	Edits []store.PlanEdit `json:"edits"`
}

// Plan renders the desired fleet and compares it with what is live.
//
// It exists because the interface offered "Apply changes" at all times and
// the server took it, so pressing it with nothing outstanding produced a
// fresh revision, a reload on every node, and a "live" banner for a change
// that did not exist. A reload is not free: ADR-011 measured a window after
// one where the WAF is not yet enforcing. Applying nothing is not harmless.
func (s *Service) Plan(ctx context.Context, tenant int64) (*PlanResult, error) {
	nodes, plans, empty, fleetSHA, _, err := s.probe(ctx, tenant)
	if err != nil {
		return nil, err
	}
	liveRev, liveSHA, err := s.Store.LiveRevision(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := &PlanResult{
		Pending: fleetSHA != liveSHA, Digest: fleetSHA,
		LiveRevision: liveRev, LiveDigest: liveSHA, Changes: []PlanChange{},
	}
	if len(empty) > 0 {
		out.Note = fmt.Sprintf("no hosts placed on %v; those nodes are skipped", empty)
	}

	// Which hosts differ, by comparing a fresh render against the
	// fingerprint recorded for each host at the last apply. The revision
	// number is stamped only into nginx.conf and the bundle manifest, never
	// into a host file, so these two renders are directly comparable.
	intent, err := s.Store.IntentFingerprints(ctx, tenant)
	if err != nil {
		return nil, err
	}
	// Compare on what actually RENDERS, not on what is attached.
	//
	// The first version compared against the host list and skipped any
	// host whose rendered fingerprint was empty. A disabled host is
	// exactly that -- still attached, no file produced -- so disabling a
	// site showed up as neither changed nor removed, and the preview said
	// "no individual site differs" about the one site that did.
	names := map[int64]string{}
	for _, n := range nodes {
		if p := plans[n.ID]; p != nil {
			for _, h := range p.hosts {
				names[h.ID] = hostName(h.Domains)
			}
		}
	}
	for _, n := range nodes {
		p := plans[n.ID]
		if p == nil {
			continue
		}
		was := intent[n.ID]
		now := p.fingerprints
		for id, fp := range now {
			prev, seen := was[id]
			switch {
			case !seen:
				out.Changes = append(out.Changes, PlanChange{
					Node: n.Name, Host: nameFor(names, id), Kind: "added"})
			case prev != fp:
				out.Changes = append(out.Changes, PlanChange{
					Node: n.Name, Host: nameFor(names, id), Kind: "changed"})
			}
		}
		for id := range was {
			if _, still := now[id]; !still {
				out.Changes = append(out.Changes, PlanChange{
					Node: n.Name, Host: nameFor(names, id), Kind: "removed"})
			}
		}
	}
	// What was done, not only what differs.
	// Say so when this fails. It used to be `if eerr == nil`, so a
	// broken query left the list empty and the dialog said "nothing was
	// recorded since the last apply" -- which reads as a fact about the
	// fleet rather than a fault, and is how this went unnoticed.
	if ed, eerr := s.Store.EditsSinceApply(ctx, tenant, 50); eerr != nil {
		slog.Warn("could not list what changed since the last apply",
			"tenant", tenant, "err", eerr)
	} else {
		out.Edits = ed
	}
	if out.Edits == nil {
		out.Edits = []store.PlanEdit{}
	}

	sort.Slice(out.Changes, func(i, j int) bool {
		if out.Changes[i].Node != out.Changes[j].Node {
			return out.Changes[i].Node < out.Changes[j].Node
		}
		return out.Changes[i].Host < out.Changes[j].Host
	})
	// The digest covers settings, exceptions, redirections, streams and the
	// GeoIP database as well as hosts, so it can differ with no per-host
	// change to show. Say so rather than presenting an empty list as
	// "nothing to do" next to an enabled button.
	if out.Pending && len(out.Changes) == 0 {
		out.Note = "fleet-wide settings changed; no individual site differs"
	}
	return out, nil
}

// nameFor falls back to the id for a host that no longer renders and so
// has no name to hand -- a removal still has to be nameable.
func nameFor(names map[int64]string, id int64) string {
	if n, ok := names[id]; ok && n != "" {
		return n
	}
	return fmt.Sprintf("host %d", id)
}

func hostName(domains []string) string {
	if len(domains) == 0 {
		return "(default site)"
	}
	return domains[0]
}
