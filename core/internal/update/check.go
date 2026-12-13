package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// Release is one published version, as the panel shows it.
type Release struct {
	Version   string `json:"version"`
	Name      string `json:"name"`
	Published string `json:"published_at"`
	Notes     string `json:"notes"`
	URL       string `json:"url"`
}

// State is the whole answer: what is installed, what exists, and
// every release in between so the panel can show more than the newest
// one when a fleet is several versions behind.
type State struct {
	Installed string    `json:"installed"`
	Latest    string    `json:"latest"`
	Available bool      `json:"available"`
	Releases  []Release `json:"releases"`
	CheckedAt string    `json:"checked_at"`
	Note      string    `json:"note,omitempty"`
}

// Checker holds the last answer. It is read by the API on every
// request and written only by the loop, so the panel never waits on
// the network and a GitHub outage shows the previous answer rather
// than an error.
type Checker struct {
	Repo      string
	Installed string
	Enabled   bool

	// Overridden by tests. The release list is the only thing this
	// package fetches, so one seam is enough.
	base string

	mu    sync.RWMutex
	state State
}

func New(repo, installed string, enabled bool) *Checker {
	c := &Checker{Repo: repo, Installed: installed, Enabled: enabled}
	c.state = State{Installed: installed}
	if !enabled {
		c.state.Note = "Update checking is off (RPM_UPDATE_CHECK=false)."
	} else if !Parse(installed).OK {
		// A build made without the version ldflag reports "dev". It
		// cannot be compared, so saying "up to date" would be a guess
		// and saying "out of date" would be worse.
		c.state.Note = "This build reports no version, so it cannot be compared with the published releases."
	}
	return c
}

// Get returns the last answer.
func (c *Checker) Get() State {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state
}

// Loop checks now and then every interval. Checking at startup
// matters: a ticker alone fires only after a full interval, so an
// instance restarted more often than that would never check at all.
func (c *Checker) Loop(ctx context.Context, every time.Duration) {
	if !c.Enabled || !Parse(c.Installed).OK {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	c.once(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.once(ctx)
		}
	}
}

func (c *Checker) once(ctx context.Context) {
	rels, err := c.fetch(ctx)
	now := time.Now().UTC().Format(time.RFC3339)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		// Keep whatever was known before; only say when it was last
		// confirmed. A failed check is not the same as being current.
		c.state.Note = "The last check did not reach the release list: " + err.Error()
		return
	}
	mine := Parse(c.Installed)
	newer := make([]Release, 0, 4)
	latest := mine
	for _, r := range rels {
		v := Parse(r.Version)
		if !v.OK {
			continue
		}
		if Newer(mine, v) {
			newer = append(newer, r)
		}
		if Newer(latest, v) {
			latest = v
		}
	}
	// Newest first: the one most people want to read is at the top,
	// and the older ones below explain what they are also getting.
	sort.Slice(newer, func(i, j int) bool {
		return Newer(Parse(newer[j].Version), Parse(newer[i].Version))
	})
	c.state = State{
		Installed: c.Installed,
		Latest:    latest.String(),
		Available: len(newer) > 0,
		Releases:  newer,
		CheckedAt: now,
	}
}

func (c *Checker) fetch(ctx context.Context) ([]Release, error) {
	base := c.base
	if base == "" {
		base = "https://api.github.com"
	}
	url := fmt.Sprintf("%s/repos/%s/releases?per_page=30", base, c.Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	// A generic agent on purpose. The request already tells GitHub the
	// instance's address; it does not need to carry anything that
	// identifies the operator or the deployment as well.
	req.Header.Set("User-Agent", "rpm-improved")

	cl := &http.Client{Timeout: 15 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the release list answered %s", resp.Status)
	}
	var raw []struct {
		TagName    string `json:"tag_name"`
		Name       string `json:"name"`
		Body       string `json:"body"`
		HTMLURL    string `json:"html_url"`
		Published  string `json:"published_at"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	// Bounded: a release body is prose, but this is still a response
	// from a machine nobody here controls.
	if err := json.NewDecoder(limited(resp.Body)).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]Release, 0, len(raw))
	for _, r := range raw {
		if r.Draft || r.Prerelease {
			continue
		}
		out = append(out, Release{
			Version:   strings.TrimPrefix(r.TagName, "v"),
			Name:      r.Name,
			Published: r.Published,
			Notes:     r.Body,
			URL:       r.HTMLURL,
		})
	}
	return out, nil
}
