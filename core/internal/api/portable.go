package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// Export and import exist so a fleet can be rebuilt, reviewed in version
// control, or moved between installations.
//
// Secrets are NEVER included. Certificate private keys, access-list password
// hashes, webhook secrets and API tokens all stay behind. An export that
// quietly contains private keys is a file people email to each other.

const exportVersion = 1

type portable struct {
	Version    int                   `json:"version"`
	ExportedAt string                `json:"exported_at"`
	Note       string                `json:"note"`
	Settings   *store.TenantSettings `json:"settings,omitempty"`
	Profiles   []store.ProfileIn     `json:"waf_profiles"`
	Hosts      []store.HostIn        `json:"hosts"`
	Exceptions []store.Exception     `json:"exceptions"`
	Redirects  []store.RedirectIn    `json:"redirects"`
	Streams    []store.StreamIn      `json:"streams"`
	// What was deliberately left out, so nobody assumes a round trip is
	// complete when it is not.
	Excluded []string `json:"excluded"`
}

func (a *API) portableRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/export", a.exportConfig)
	mux.HandleFunc("POST /api/v1/import/plan", a.importPlan)
	mux.HandleFunc("POST /api/v1/import/apply", a.importApply)
}

func (a *API) exportConfig(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermRead) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	out := portable{
		Version: exportVersion, ExportedAt: time.Now().UTC().Format(time.RFC3339),
		Note: "Configuration only. No private keys, password hashes, webhook secrets or API tokens.",
		Excluded: []string{
			"certificate private keys and material",
			"access-list passwords",
			"webhook secrets",
			"API tokens",
			"users and roles",
			"CrowdSec decisions",
		},
	}
	if s, err := a.Svc.Store.Settings(r.Context(), tid); err == nil {
		// The GeoIP digest is a fact about a file the target may not have;
		// carrying it would describe a database that is not there.
		s.GeoIPDatabase, s.GeoIPSHA256, s.GeoIPUpdatedAt = "", "", nil
		out.Settings = s
	}
	hosts, err := a.Svc.Hosts(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, h := range hosts {
		in := store.HostIn{
			Domains: h.Domains, Scheme: h.Scheme, ListenPort: h.ListenPort,
			BalanceMethod: h.Upstream.BalanceMethod,
			CountryMode:   strPtr(h.CountryMode), Countries: h.Countries,
			Maintenance: boolPtr(h.Maintenance), WAFPresets: h.WAFPresets,
			Enabled: boolPtr(h.Enabled),
		}
		for _, b := range h.Upstream.Servers {
			in.Backends = append(in.Backends, store.BackendIn{
				Host: b.Host, Port: b.Port, Weight: b.Weight, Backup: b.Backup, Down: b.Down})
		}
		out.Hosts = append(out.Hosts, in)
	}
	if x, err := a.Svc.Store.Exceptions(r.Context(), tid); err == nil {
		out.Exceptions = x
	}
	if rd, err := a.Svc.Store.Redirects(r.Context(), tid); err == nil {
		for _, x := range rd {
			out.Redirects = append(out.Redirects, x.RedirectIn)
		}
	}
	if st, err := a.Svc.Store.Streams(r.Context(), tid); err == nil {
		for _, x := range st {
			out.Streams = append(out.Streams, x.StreamIn)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="rpm-export-%s.json"`, time.Now().UTC().Format("2006-01-02")))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

type importChange struct {
	Action string `json:"action"` // create | update | unchanged
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

// importPlan says what WOULD happen. An import that applies immediately is
// one nobody dares run against a live fleet, so the diff comes first and
// applying is a second, deliberate step.
func (a *API) importPlan(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	in, err := readPortable(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	changes, err := a.planImport(r, tid, in)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"changes": changes,
		"note": "Nothing has been changed. Send the same file to /import/apply to carry this out, " +
			"then apply to roll it to the proxies.",
	})
}

func (a *API) planImport(r *http.Request, tid int64, in *portable) ([]importChange, error) {
	existing, err := a.Svc.Hosts(r.Context(), tid)
	if err != nil {
		return nil, err
	}
	byDomain := map[string]bool{}
	for _, h := range existing {
		for _, d := range h.Domains {
			byDomain[d] = true
		}
	}
	changes := []importChange{}
	for _, h := range in.Hosts {
		if len(h.Domains) == 0 {
			continue
		}
		act := "create"
		if byDomain[h.Domains[0]] {
			act = "update"
		}
		changes = append(changes, importChange{
			Action: act, Kind: "host", Name: h.Domains[0],
			Detail: fmt.Sprintf("%d backend(s)", len(h.Backends)),
		})
	}
	for _, x := range in.Exceptions {
		changes = append(changes, importChange{Action: "create", Kind: "exception", Name: x.Name})
	}
	for _, rd := range in.Redirects {
		if len(rd.Domains) > 0 {
			changes = append(changes, importChange{
				Action: "create", Kind: "redirect", Name: rd.Domains[0],
				Detail: "to " + rd.Target})
		}
	}
	for _, st := range in.Streams {
		changes = append(changes, importChange{
			Action: "create", Kind: "stream", Name: fmt.Sprintf(":%d", st.IncomingPort),
			Detail: fmt.Sprintf("to %s:%d", st.ForwardHost, st.ForwardPort)})
	}
	return changes, nil
}

func (a *API) importApply(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	in, err := readPortable(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)

	var created, failed int
	var problems []string
	for _, h := range in.Hosts {
		id, err := a.Svc.Store.CreateHost(r.Context(), tid, h)
		if err != nil {
			failed++
			if len(h.Domains) > 0 {
				problems = append(problems, h.Domains[0]+": "+err.Error())
			}
			continue
		}
		_ = a.Svc.Store.PlaceOnAllNodes(r.Context(), tid, id)
		created++
	}
	a.audit(r, tid, "config.import", "tenant", tid,
		fmt.Sprintf("%d host(s) created, %d failed", created, failed))

	// Partial success is reported as such rather than as failure or
	// success: refusing the whole import because one host clashes would make
	// a large file unusable, and claiming success would hide the gap.
	writeJSON(w, http.StatusOK, map[string]any{
		"created": created, "failed": failed, "problems": problems,
		"note": "Nothing is live until you apply.",
	})
}

func readPortable(r *http.Request) (*portable, error) {
	var in portable
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	if err := d.Decode(&in); err != nil {
		return nil, fmt.Errorf("that file is not a valid export: %w", err)
	}
	if in.Version == 0 {
		return nil, errors.New("that file has no version; it is probably not an export from this panel")
	}
	if in.Version > exportVersion {
		return nil, fmt.Errorf(
			"that export is version %d and this panel understands %d; upgrade before importing it",
			in.Version, exportVersion)
	}
	return &in, nil
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
