package api

import (
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"io"
	"net/http"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/npmimport"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// npmImportRoutes exposes reading an NginxProxyManager dump.
//
// Two endpoints, not one. An import that writes on the first call gives
// nobody a chance to see what a migration decided, and the decisions are
// the interesting part: which hosts were soft-deleted in the old
// install, which access-list users arrive without a password, which
// certificates cannot come at all.
func (a *API) npmImportRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/import/npm/plan", a.npmPlan)
	mux.HandleFunc("POST /api/v1/import/npm/apply", a.npmApply)
}

const maxDump = 64 << 20 // 64 MiB: an NPM database is tiny; this is a guard, not a target

func readNPM(r *http.Request) (*npmimport.Result, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxDump+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDump {
		return nil, fmt.Errorf("dump is larger than %d MiB", maxDump>>20)
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("no dump was sent")
	}
	tables, err := npmimport.Parse(string(body))
	if err != nil {
		return nil, err
	}
	return npmimport.Map(tables)
}

func (a *API) npmPlan(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	res, err := readNPM(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	// Which of these names already exist here, so an import never
	// silently shadows a host that is already serving.
	existing := map[string]bool{}
	if hosts, herr := a.Svc.Hosts(r.Context(), tid); herr == nil {
		for _, h := range hosts {
			for _, d := range h.Domains {
				existing[strings.ToLower(d)] = true
			}
		}
	}
	clash := []string{}
	for _, h := range res.Hosts {
		for _, d := range h.Domains {
			if existing[strings.ToLower(d)] {
				clash = append(clash, d)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result":    res,
		"conflicts": clash,
		"counts": map[string]int{
			"hosts": len(res.Hosts), "redirects": len(res.Redirects),
			"dead_hosts": len(res.Dead), "streams": len(res.Streams),
			"access_lists": len(res.Lists),
		},
	})
}

func (a *API) npmApply(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermHostWrite) {
		return
	}
	res, err := readNPM(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	existing := map[string]bool{}
	if hosts, herr := a.Svc.Hosts(r.Context(), tid); herr == nil {
		for _, h := range hosts {
			for _, d := range h.Domains {
				existing[strings.ToLower(d)] = true
			}
		}
	}

	listIDs := map[string]int64{}
	created, skipped := 0, []string{}
	downgraded := []string{}
	for _, l := range res.Lists {
		in := store.AccessListIn{Name: l.Name, SatisfyAny: l.SatisfyAny, PassAuth: l.PassAuth}
		for _, c := range l.Clients {
			in.Rules = append(in.Rules, store.AccessRule{Directive: c.Directive, Address: c.Address})
		}
		id, aerr := a.Svc.Store.SaveAccessList(r.Context(), tid, 0, in)
		if aerr != nil {
			skipped = append(skipped, fmt.Sprintf("access list %q: %v", l.Name, aerr))
			continue
		}
		listIDs[l.Name] = id
	}

	for _, h := range res.Hosts {
		dup := false
		for _, d := range h.Domains {
			if existing[strings.ToLower(d)] {
				dup = true
			}
		}
		if dup {
			// Refused, not merged. Two hosts claiming one name means
			// nginx serves the first and silently ignores the rest.
			skipped = append(skipped, fmt.Sprintf("%s: a host here already claims that name", strings.Join(h.Domains, ", ")))
			continue
		}
		in := store.HostIn{
			Domains: h.Domains, Scheme: h.Scheme, ListenPort: 80,
			Enabled: boolPtr(h.Enabled), Websockets: boolPtr(h.Websockets),
			BlockExploits: boolPtr(h.BlockExploits),
			SSLForced:     boolPtr(h.SSLForced), HTTP2: boolPtr(h.HTTP2),
			HSTS: boolPtr(h.HSTS), HSTSSubdomains: boolPtr(h.HSTSSub),
			AdvancedConfig: strPtr(h.Advanced),
		}
		for _, b := range h.Backends {
			in.Backends = append(in.Backends, store.BackendIn{Host: b.Host, Port: b.Port, Weight: 1})
		}
		for _, l := range h.Locations {
			li := store.LocationIn{Path: l.Path, MatchType: "prefix", Scheme: l.Scheme, Advanced: l.Advanced}
			for _, b := range l.Backends {
				li.Backends = append(li.Backends, store.BackendIn{Host: b.Host, Port: b.Port, Weight: 1})
			}
			in.Locations = append(in.Locations, li)
		}
		if id, ok := listIDs[h.AccessList]; ok && h.AccessList != "" {
			in.AccessListID = &id
		}
		// Force-SSL without a certificate is refused by Validate, and
		// NPM's certificates cannot come across -- their private keys
		// live on the old host's filesystem. Dropping the host would
		// lose it entirely over a flag, so it is imported with the flag
		// off and the fact recorded. Issue a certificate here and turn
		// it back on.
		if h.SSLForced {
			in.SSLForced = boolPtr(false)
			in.HSTS = boolPtr(false)
			downgraded = append(downgraded, strings.Join(h.Domains, ", "))
		}
		if verr := in.Validate(); verr != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", strings.Join(h.Domains, ", "), verr))
			continue
		}
		if _, cerr := a.Svc.Store.CreateHost(r.Context(), tid, in); cerr != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", strings.Join(h.Domains, ", "), cerr))
			continue
		}
		created++
		for _, d := range h.Domains {
			existing[strings.ToLower(d)] = true
		}
	}

	a.audit(r, tid, "import.npm", "proxy_host", 0, fmt.Sprintf("%d hosts", created))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "hosts_created": created,
		"access_lists_created": len(listIDs),
		"skipped":              skipped,
		"notes":                append(res.Notes, downgradeNote(downgraded)...),
		"not_imported":         res.Skipped,
		// Nothing reaches a node until an apply, same as every other
		// change made here.
		"pending_apply": created > 0,
	})
}

// downgradeNote names every host that arrived with force-SSL turned off,
// so "imported" never quietly means "imported less secure than it was".
func downgradeNote(hosts []string) []string {
	if len(hosts) == 0 {
		return nil
	}
	return []string{fmt.Sprintf(
		"force SSL and HSTS were turned OFF on %d host(s) -- %s -- because their certificates "+
			"could not be imported. Issue a certificate for each and turn both back on",
		len(hosts), strings.Join(hosts, "; "))}
}
