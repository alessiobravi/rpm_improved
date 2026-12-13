package api

import (
	"errors"
	"net/http"

	"github.com/alessiobravi/rpm_improved/core/internal/acme/dns"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
)

func (a *API) dnsProviderRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/dns-providers", a.listDNSProviders)
	mux.HandleFunc("GET /api/v1/dns-providers/kinds", a.dnsProviderKinds)
	mux.HandleFunc("POST /api/v1/dns-providers", a.createDNSProvider)
	mux.HandleFunc("PUT /api/v1/dns-providers/{id}", a.updateDNSProvider)
	mux.HandleFunc("DELETE /api/v1/dns-providers/{id}", a.deleteDNSProvider)
	mux.HandleFunc("POST /api/v1/dns-providers/{id}/test", a.testDNSProvider)
}

// dnsProviderKinds describes every provider so the form can be built
// without the front end knowing anything about providers.
func (a *API) dnsProviderKinds(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, dns.Specs())
}

func (a *API) listDNSProviders(w http.ResponseWriter, r *http.Request) {
	tid, _ := a.tenant(r)
	p, err := a.Svc.Store.DNSProviders(r.Context(), tid)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) createDNSProvider(w http.ResponseWriter, r *http.Request) {
	a.saveDNSProvider(w, r, 0)
}

func (a *API) updateDNSProvider(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.saveDNSProvider(w, r, id)
}

func (a *API) saveDNSProvider(w http.ResponseWriter, r *http.Request, id int64) {
	// Settings write means the ability to change DNS for a domain, which
	// is the ability to obtain a certificate for it. Owner-level.
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	var in struct {
		Name     string            `json:"name"`
		Kind     string            `json:"kind"`
		Settings map[string]string `json:"settings"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Built before storing, so bad credentials are refused at the form
	// rather than discovered at two in the morning during a renewal.
	if id == 0 {
		if _, err := dns.New(in.Kind, in.Settings); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
	}
	tid, _ := a.tenant(r)
	newID, err := a.Svc.Store.SaveDNSProvider(r.Context(), tid, id, in.Name, in.Kind, in.Settings)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	// The name, never the settings.
	a.audit(r, tid, "dns_provider.save", "dns_provider", newID, in.Name+" ("+in.Kind+")")
	writeJSON(w, http.StatusOK, map[string]any{"id": newID})
}

func (a *API) deleteDNSProvider(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, _ := a.tenant(r)
	if err := a.Svc.Store.DeleteDNSProvider(r.Context(), tid, id); err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "dns_provider.delete", "dns_provider", id, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// testDNSProvider publishes a harmless record, checks it appears, and
// removes it.
//
// Worth its own button because the alternative is finding out during a
// renewal, at which point the certificate is already close to expiry and
// the person who set the credentials up has moved on.
func (a *API) testDNSProvider(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Domain string `json:"domain"`
	}
	_ = decode(r, &in)
	if in.Domain == "" {
		fail(w, http.StatusBadRequest,
			errors.New("give a domain to test with; the record is published and removed again"))
		return
	}
	tid, _ := a.tenant(r)
	out, err := a.Svc.TestDNSProvider(r.Context(), tid, id, in.Domain)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "log": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}
