package api

import (
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// Enrolment by token.
//
// mintEnrolment is for the operator and needs their session.
// redeemEnrolment is for the machine being enrolled and is
// authenticated by the token itself -- it cannot require a session,
// because the thing calling it is a proxy that has no account.

const enrolmentTTL = 15 * time.Minute

func (a *API) mintEnrolment(w http.ResponseWriter, r *http.Request) {
	if !a.requirePerm(w, r, auth.PermSettingsWrite) {
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	var in store.NodeIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := in.ValidateAddress(); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "frontend"
	}
	tok, err := a.Svc.Store.NewEnrolmentToken(r.Context(), tid, name, in.AgentURL, enrolmentTTL)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, tid, "node.enrolment_token", "node", 0, name)

	ver := os.Getenv("RPM_VERSION")
	if ver == "" {
		ver = "latest"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      tok.Token,
		"expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339),
		"minutes":    int(enrolmentTTL.Minutes()),
		"version":    ver,
	})
}

// redeemEnrolment signs a certificate request presented with a valid
// token. No session: the caller is a machine that does not have one,
// and the token is the whole of its authority. Nothing secret comes
// back -- the key never left the machine that generated it.
func (a *API) redeemEnrolment(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
		CSR   string `json:"csr"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if in.Token == "" || in.CSR == "" {
		fail(w, http.StatusBadRequest, errors.New("both a token and a certificate request are needed"))
		return
	}
	creds, name, err := a.Svc.Store.RedeemEnrolment(r.Context(), in.Token, in.CSR)
	if err != nil {
		// One status for every refusal. Telling a caller whether a
		// token was unknown, spent or expired tells somebody guessing
		// which guesses are closer.
		fail(w, http.StatusForbidden, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ca_pem": creds.CAPEM, "cert_pem": creds.CertPEM, "node_name": name,
	})
}
