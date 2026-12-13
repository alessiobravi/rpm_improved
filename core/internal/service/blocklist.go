package service

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// refreshBlocklist fetches one source and pushes what it holds into
// CrowdSec as decisions under that source's own name.
//
// Pushing rather than enforcing separately is deliberate: the bouncer
// on each proxy already acts on CrowdSec's decisions, so a list that
// arrives this way is enforced by the path that is already proven,
// shows up in the per-origin counts beside CAPI, and can be muted with
// the same switch.
func (s *Service) refreshBlocklist(ctx context.Context, id int64, name, url string, ttlHours int) (int, error) {
	cs := s.CSClient
	if cs == nil {
		return 0, fmt.Errorf("CrowdSec is not configured, so there is nothing to push a list into")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	// A generic client name: the list host has no business knowing
	// whose installation this is.
	req.Header.Set("User-Agent", "rpm-blocklist/1.0")
	cl := &http.Client{Timeout: 90 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s answered %s", url, resp.Status)
	}

	// 12 MiB is roughly 700k addresses, well past any sane list, and
	// stops a wrong URL turning into unbounded memory.
	lim := io.LimitReader(resp.Body, 12<<20)
	sc := bufio.NewScanner(lim)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	seen := map[string]bool{}
	ordered := make([]string, 0, 4096)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		// Comments in the two styles these lists actually use.
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Some lists carry "address  # why", others are CSV.
		if i := strings.IndexAny(line, " \t,;#"); i > 0 {
			line = strings.TrimSpace(line[:i])
		}
		if !validTarget(line) || seen[line] {
			continue
		}
		seen[line] = true
		ordered = append(ordered, line)
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if len(ordered) == 0 {
		return 0, fmt.Errorf("%s held no usable addresses — check the format", url)
	}

	dur := fmt.Sprintf("%dh", ttlHours)
	pushed := 0
	for _, v := range ordered {
		if ctx.Err() != nil {
			return pushed, ctx.Err()
		}
		if err := cs.BanAs(ctx, v, dur, "blocklist:"+name, "list:"+name, "list:"+name); err != nil {
			// One bad entry must not lose the rest of the list.
			slog.Debug("blocklist entry refused", "source", name, "value", v, "err", err)
			continue
		}
		pushed++
	}
	slog.Info("blocklist refreshed", "source", name, "parsed", len(ordered), "pushed", pushed)
	return pushed, nil
}

// validTarget accepts a bare address or a CIDR and nothing else.
//
// Anything else in one of these files is a hostname, a header or junk,
// and pushing it would put a decision CrowdSec cannot match into the
// per-origin counts.
func validTarget(v string) bool {
	if strings.Contains(v, "/") {
		_, _, err := net.ParseCIDR(v)
		return err == nil
	}
	return net.ParseIP(v) != nil
}

// BlocklistRefreshLoop keeps every enabled source current.
//
// It wakes hourly rather than per-source: the schedules are in hours,
// the work is trivial when nothing is due, and one timer is easier to
// reason about than one per row.
func (s *Service) BlocklistRefreshLoop(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	s.refreshDueBlocklists(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshDueBlocklists(ctx)
		}
	}
}

func (s *Service) refreshDueBlocklists(ctx context.Context) {
	tenants, err := s.Store.Tenants(ctx)
	if err != nil {
		slog.Warn("blocklist loop: cannot list tenants", "err", err)
		return
	}
	for _, t := range tenants {
		tid := t.ID
		srcs, err := s.Store.BlocklistSources(ctx, tid)
		if err != nil {
			continue
		}
		for _, b := range srcs {
			if !b.Enabled || !b.Due {
				continue
			}
			n, ferr := s.refreshBlocklist(ctx, b.ID, b.Name, b.URL, b.TTLHours)
			msg := ""
			if ferr != nil {
				msg = ferr.Error()
			}
			if err := s.Store.RecordBlocklistFetch(ctx, b.ID, n, msg); err != nil {
				slog.Warn("blocklist: cannot record fetch", "source", b.Name, "err", err)
			}
		}
	}
}

// RefreshBlocklistNow is the button on the screen.
func (s *Service) RefreshBlocklistNow(ctx context.Context, tenant, id int64) (int, error) {
	srcs, err := s.Store.BlocklistSources(ctx, tenant)
	if err != nil {
		return 0, err
	}
	for _, b := range srcs {
		if b.ID != id {
			continue
		}
		n, ferr := s.refreshBlocklist(ctx, b.ID, b.Name, b.URL, b.TTLHours)
		msg := ""
		if ferr != nil {
			msg = ferr.Error()
		}
		_ = s.Store.RecordBlocklistFetch(ctx, b.ID, n, msg)
		return n, ferr
	}
	return 0, fmt.Errorf("no such blocklist source")
}
