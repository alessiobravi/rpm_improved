package api

import (
	"errors"
	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"net/http"
	"strconv"
	"strings"
)

// challengeRoutes is open on purpose. The CA fetches this with no credentials
// from an address nobody can predict, so it cannot be behind authentication.
// It discloses only a token the CA just asked us to publish.
func (a *API) challengeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/acme-challenge/{token}", a.acmeChallenge)
}

func (a *API) acmeChallenge(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	// A token is base64url from the CA. Anything else is someone probing, and
	// is not worth a database round trip.
	if token == "" || len(token) > 256 || strings.ContainsAny(token, "/\\. ") {
		http.NotFound(w, r)
		return
	}
	keyauth, err := a.Svc.Store.Challenge(r.Context(), token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(keyauth))
}

func (a *API) certRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/certificates/request", a.requestCert)
	mux.HandleFunc("POST /api/v1/certificates/{id}/renew", a.renewCert)
	mux.HandleFunc("PATCH /api/v1/certificates/{id}", a.renameCert)
	mux.HandleFunc("PUT /api/v1/certificates/{id}", a.replaceCert)
	mux.HandleFunc("GET /api/v1/certificates/{id}/attempts", a.certAttempts)
}

// issuanceOn reports whether certificates may be issued, preferring the
// panel's setting over the environment it started with. Without this the
// only way to switch issuance on was a file on the host and a restart.
// The asking organisation's own setting, not the first one's.
//
// This read DefaultTenant, which is the oldest organisation on the
// installation and almost never the one asking. With a second
// organisation that means one customer's switch governs everybody's:
// turn issuance off in the first and no other organisation can get a
// certificate, turn it on and every organisation can, whatever their own
// setting says. The only symptom is a request that refuses, or one that
// should have refused and did not.
func (a *API) issuanceOn(r *http.Request) bool {
	tid, err := a.tenant(r)
	if err != nil {
		return a.Certs != nil
	}
	set, err := a.Svc.Store.Settings(r.Context(), tid)
	if err != nil || set.ACMEEnabled == nil {
		return a.Certs != nil
	}
	return *set.ACMEEnabled
}

func (a *API) requestCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	if a.Certs == nil || !a.issuanceOn(r) {
		fail(w, http.StatusNotImplemented,
			errors.New("certificate issuance is switched off. Turn it on under "+
				"Settings, where the authority and contact address live too"))
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var body struct {
		NiceName string   `json:"nice_name"`
		Domains  []string `json:"domains"`
		Staging  bool     `json:"staging"`
	}
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if len(body.Domains) == 0 {
		fail(w, http.StatusBadRequest, errors.New("at least one domain is required"))
		return
	}
	id, err := a.Certs.Request(r.Context(), tid, body.NiceName, body.Domains, body.Staging)
	if err != nil {
		fail(w, status(err), err)
		return
	}
	a.audit(r, tid, "certificate.request", "certificate", id, strings.Join(body.Domains, ","))
	// 202, not 201: the order has started, and whether it succeeds is not yet
	// known. Saying "created" here would be a lie roughly one time in ten.
	writeJSON(w, http.StatusAccepted, map[string]any{
		"id": id,
		"note": "issuance started; watch the attempts for this certificate. " +
			"Each domain must resolve to a proxy in this fleet with port 80 reachable.",
	})
}

func (a *API) renewCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	if a.Certs == nil {
		fail(w, http.StatusNotImplemented, errors.New("ACME is not configured"))
		return
	}
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	staging := r.URL.Query().Get("staging") == "true"
	if err := a.Certs.Renew(r.Context(), id, staging); err != nil {
		fail(w, status(err), err)
		return
	}
	tid, _ := a.tenant(r)
	a.audit(r, tid, "certificate.renew", "certificate", id, "")
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func (a *API) certAttempts(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	limit := 10
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 50 {
		limit = n
	}
	at, err := a.Svc.Store.Attempts(r.Context(), id, limit)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, at)
}

// renameCert and replaceCert are the only two things about a
// certificate that can change.
//
// The material is signed by a CA and the domains are inside that
// signature, so there is nothing else to edit. The name is ours, and
// it is what every screen shows.
func (a *API) renameCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Name string `json:"nice_name"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.RenameCertificate(r.Context(), tid, id, in.Name); serr != nil {
		fail(w, status(serr), serr)
		return
	}
	a.audit(r, tid, "certificate.rename", "certificate", id, in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) replaceCert(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermCertWrite) {
		return
	}
	tid, _ := a.tenant(r)
	id, err := pathID(r)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if derr := decode(r, &in); derr != nil {
		fail(w, http.StatusBadRequest, derr)
		return
	}
	if serr := a.Svc.Store.ReplaceCertificateMaterial(r.Context(), tid, id, in.CertPEM, in.KeyPEM); serr != nil {
		fail(w, http.StatusBadRequest, serr)
		return
	}
	a.audit(r, tid, "certificate.replace", "certificate", id, "material replaced")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"note": "stored — apply to send it to the proxies"})
}
