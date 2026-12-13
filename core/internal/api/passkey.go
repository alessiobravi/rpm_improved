package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

const ceremonyTTL = 5 * time.Minute

func newKey() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *API) passkeyRoutes(mux *http.ServeMux) {
	// Login ceremonies are open: the point of a passkey is to sign in with it.
	mux.HandleFunc("POST /api/v1/auth/passkey/login/begin", a.pkLoginBegin)
	mux.HandleFunc("POST /api/v1/auth/passkey/login/finish", a.pkLoginFinish)
}

func (a *API) passkeyProtected(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/passkeys", a.pkList)
	mux.HandleFunc("POST /api/v1/auth/passkeys/register/begin", a.pkRegBegin)
	mux.HandleFunc("POST /api/v1/auth/passkeys/register/finish", a.pkRegFinish)
	mux.HandleFunc("DELETE /api/v1/auth/passkeys/{id}", a.pkDelete)
}

func (a *API) wa(w http.ResponseWriter) (*webauthn.WebAuthn, bool) {
	if a.WebAuthn == nil {
		fail(w, http.StatusNotImplemented,
			errors.New("passkeys are not configured; set RPM_WEBAUTHN_RPID and RPM_WEBAUTHN_ORIGIN"))
		return nil, false
	}
	return a.WebAuthn, true
}

func (a *API) identity(r *http.Request, userID int64, email, name string) (*auth.Identity, error) {
	creds, err := a.Svc.Store.Credentials(r.Context(), userID)
	if err != nil {
		return nil, err
	}
	return &auth.Identity{ID: userID, Email: email, DisplayName: name, Creds: creds}, nil
}

// person returns the signed-in user, or refuses.
//
// A passkey belongs to a PERSON. An API token has no person behind it, and
// every handler below dereferenced userOf(r) directly -- which panicked on
// a nil pointer and dropped the connection, so the caller saw no response
// at all rather than an error. A 403 that says why is the whole fix.
func (a *API) person(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusForbidden,
			errors.New("a passkey belongs to a person; an API token does not have one"))
		return nil, false
	}
	return u, true
}

func (a *API) pkList(w http.ResponseWriter, r *http.Request) {
	u, ok2 := a.person(w, r)
	if !ok2 {
		return
	}
	keys, err := a.Svc.Store.Passkeys(r.Context(), u.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

func (a *API) pkRegBegin(w http.ResponseWriter, r *http.Request) {
	wan, ok := a.wa(w)
	if !ok {
		return
	}
	u, ok2 := a.person(w, r)
	if !ok2 {
		return
	}
	id, err := a.identity(r, u.ID, u.Email, u.Name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Exclude what is already registered, so a second tap on the same key is a
	// clear "already registered" rather than a silent duplicate.
	excl := make([]protocol.CredentialDescriptor, 0, len(id.Creds))
	for _, c := range id.Creds {
		excl = append(excl, c.Descriptor())
	}
	opts, sess, err := wan.BeginRegistration(id,
		webauthn.WithExclusions(excl),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
	)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	key := newKey()
	if err := a.Svc.Store.PutWebAuthnSession(r.Context(), key, &u.ID, sess, ceremonyTTL); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "options": opts})
}

func (a *API) pkRegFinish(w http.ResponseWriter, r *http.Request) {
	wan, ok := a.wa(w)
	if !ok {
		return
	}
	u, ok2 := a.person(w, r)
	if !ok2 {
		return
	}
	var body struct {
		Key      string          `json:"key"`
		Name     string          `json:"name"`
		Response json.RawMessage `json:"response"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var sess webauthn.SessionData
	if _, err := a.Svc.Store.TakeWebAuthnSession(r.Context(), body.Key, &sess); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Response)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	id, err := a.identity(r, u.ID, u.Email, u.Name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	cred, err := wan.CreateCredential(id, sess, parsed)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	name := body.Name
	if name == "" {
		name = "passkey"
	}
	if err := a.Svc.Store.AddCredential(r.Context(), u.ID, name, cred); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) pkDelete(w http.ResponseWriter, r *http.Request) {
	u, ok2 := a.person(w, r)
	if !ok2 {
		return
	}
	var id int64
	if _, err := fmtSscan(r.PathValue("id"), &id); err != nil {
		fail(w, http.StatusBadRequest, errors.New("invalid id"))
		return
	}
	if err := a.Svc.Store.DeleteCredential(r.Context(), u.ID, id); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// pkLoginBegin starts a discoverable-credential ceremony: the browser offers
// whatever passkey it holds for this site, so no username is typed first.
func (a *API) pkLoginBegin(w http.ResponseWriter, r *http.Request) {
	wan, ok := a.wa(w)
	if !ok {
		return
	}
	opts, sess, err := wan.BeginDiscoverableLogin()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	key := newKey()
	if err := a.Svc.Store.PutWebAuthnSession(r.Context(), key, nil, sess, ceremonyTTL); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "options": opts})
}

func (a *API) pkLoginFinish(w http.ResponseWriter, r *http.Request) {
	wan, ok := a.wa(w)
	if !ok {
		return
	}
	var body struct {
		Key      string          `json:"key"`
		Response json.RawMessage `json:"response"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var sess webauthn.SessionData
	if _, err := a.Svc.Store.TakeWebAuthnSession(r.Context(), body.Key, &sess); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body.Response)
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}

	ip := clientIP(r)
	cred, err := wan.ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (webauthn.User, error) {
			u, err := a.Svc.Store.UserByCredential(r.Context(), rawID)
			if err != nil {
				return nil, err
			}
			if u.Disabled {
				return nil, errors.New("account disabled")
			}
			return a.identity(r, u.ID, u.Email, u.Name)
		}, sess, parsed)
	if err != nil {
		a.Svc.Store.RecordLogin(r.Context(), "", ip, false, "passkey rejected")
		fail(w, http.StatusUnauthorized, errors.New("that passkey was not accepted"))
		return
	}

	u, err := a.Svc.Store.UserByCredential(r.Context(), cred.ID)
	if err != nil {
		fail(w, http.StatusUnauthorized, errors.New("unknown credential"))
		return
	}
	// A counter that goes backwards is what a cloned authenticator looks like.
	// Record it rather than silently accepting.
	_ = a.Svc.Store.UpdateSignCount(r.Context(), cred.ID,
		cred.Authenticator.SignCount, cred.Authenticator.CloneWarning)

	// A passkey is possession plus a local user check, so it stands on its own:
	// no second TOTP step on top of it.
	a.startSession(w, r, u, true)
	a.Svc.Store.RecordLogin(r.Context(), u.Email, ip, true, "passkey")
	a.Svc.Store.NoteLoginSuccess(r.Context(), u.ID, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": u, "clone_warning": cred.Authenticator.CloneWarning,
	})
}
