package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

/*
Sign-in through an identity provider.

Authorization Code with PKCE, which is what every provider now expects and
the only flow that is safe for a confidential client whose secret might
leak. The implicit flow is not offered and will not be.

Three things here are security decisions rather than plumbing, and each is
a known way to take over an account:

  * The state is single-use, short-lived, and bound to a cookie in THIS
    browser. State alone proves only that the response matches a request
    somebody made -- not that it was this person.
  * The nonce is checked inside the ID token, which is what stops a token
    obtained elsewhere being replayed here.
  * An unverified email never matches an existing local account. If the
    provider says email_verified is false, linking it would let anyone who
    can register an address at that provider take over the account with
    the same address here.
*/

// OIDC holds the configured provider. Nil disables every route below,
// rather than registering endpoints that fail.
type OIDC struct {
	Provider     *oidc.Provider
	Verifier     *oidc.IDTokenVerifier
	Config       oauth2.Config
	GroupsClaim  string
	RoleMap      map[string]string
	AllowSignup  bool
	DefaultRoles []string
	Label        string
}

// pending is one in-flight sign-in. Held in memory, not the database: it
// lives for a minute, and a restart losing them costs one retry.
type pending struct {
	nonce    string
	verifier string
	expires  time.Time
}

var (
	pendMu sync.Mutex
	pend   = map[string]pending{}
)

func putPending(state string, p pending) {
	pendMu.Lock()
	defer pendMu.Unlock()
	// Swept on write rather than by a goroutine: this map is only touched
	// during a sign-in, so there is nothing to sweep when nobody is
	// signing in.
	now := time.Now()
	for k, v := range pend {
		if now.After(v.expires) {
			delete(pend, k)
		}
	}
	pend[state] = p
}

// takePending reads and DELETES in one step. A state that can be used
// twice is a replay.
func takePending(state string) (pending, bool) {
	pendMu.Lock()
	defer pendMu.Unlock()
	p, ok := pend[state]
	delete(pend, state)
	if !ok || time.Now().After(p.expires) {
		return pending{}, false
	}
	return p, true
}

func (a *API) oidcRoutes(mux *http.ServeMux) {
	if a.OIDC == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/auth/oidc/start", a.oidcStart)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", a.oidcCallback)
}

const oidcStateCookie = "rpm_oidc_state"

// overTLS reports whether the browser reached us over https. r.TLS
// alone is wrong for the shipped deployment: RPM sits behind its own
// proxy, which terminates TLS and forwards plain http, so r.TLS is
// nil on every request and the Secure flag would never be set on the
// connection that most needs it.
func overTLS(r *http.Request) bool {
	return r.TLS != nil ||
		strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func randomURLSafe(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (a *API) oidcStart(w http.ResponseWriter, r *http.Request) {
	state, err := randomURLSafe(32)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	nonce, err := randomURLSafe(32)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	verifier, err := randomURLSafe(48)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	putPending(state, pending{nonce: nonce, verifier: verifier,
		expires: time.Now().Add(10 * time.Minute)})

	// The state also goes in a cookie. Without this, a state returned to
	// a DIFFERENT browser is still accepted, which is how login CSRF
	// works: an attacker completes a sign-in and hands the victim a URL
	// that logs them into the attacker's account.
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: state, Path: "/",
		HttpOnly: true, Secure: overTLS(r), SameSite: http.SameSiteLaxMode,
		MaxAge: 600,
	})

	url := a.OIDC.Config.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"))
	http.Redirect(w, r, url, http.StatusFound)
}

func (a *API) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// The provider's own words. "access_denied" usually means the
		// person pressed cancel, which is not a failure worth alarming
		// them about.
		oidcFail(w, r, fmt.Sprintf("%s: %s", e, q.Get("error_description")))
		return
	}
	state := q.Get("state")
	c, err := r.Cookie(oidcStateCookie)
	if err != nil || c.Value == "" || c.Value != state {
		oidcFail(w, r, "this sign-in did not start in this browser, so it was not completed")
		return
	}
	// Clear it either way: it is single-use. Same attributes as when
	// it was set -- a browser matches a replacement on more than the
	// name, and one that does not match leaves the original in place.
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: "", Path: "/",
		HttpOnly: true, Secure: overTLS(r), SameSite: http.SameSiteLaxMode,
		MaxAge: -1,
	})

	p, ok := takePending(state)
	if !ok {
		oidcFail(w, r, "this sign-in took too long, or was already completed; start again")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	tok, err := a.OIDC.Config.Exchange(ctx, q.Get("code"),
		oauth2.SetAuthURLParam("code_verifier", p.verifier))
	if err != nil {
		oidcFail(w, r, "the identity provider would not exchange the code: "+err.Error())
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok {
		oidcFail(w, r, "the identity provider returned no ID token")
		return
	}
	idToken, err := a.OIDC.Verifier.Verify(ctx, rawID)
	if err != nil {
		oidcFail(w, r, "the ID token did not verify: "+err.Error())
		return
	}
	if idToken.Nonce != p.nonce {
		// A valid token for the wrong request. This is the replay case.
		oidcFail(w, r, "the ID token belongs to a different sign-in")
		return
	}

	var claims struct {
		Email    string   `json:"email"`
		Verified *bool    `json:"email_verified"`
		Name     string   `json:"name"`
		Groups   []string `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		oidcFail(w, r, "could not read the claims: "+err.Error())
		return
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		oidcFail(w, r, "the identity provider sent no email address, so there is nothing to match on")
		return
	}
	// An explicit false is a refusal. A missing claim is accepted, because
	// several providers omit it for accounts they consider internally
	// verified -- but a false is the provider telling us it is not.
	if claims.Verified != nil && !*claims.Verified {
		oidcFail(w, r, "the identity provider reports this address as unverified")
		return
	}

	u, err := a.Svc.Store.UserByEmail(ctx, email)
	switch {
	case err == nil && u.Disabled:
		oidcFail(w, r, "that account is disabled here")
		return
	case err != nil:
		if !a.OIDC.AllowSignup {
			oidcFail(w, r, "there is no account for "+email+
				" here, and automatic creation is switched off")
			return
		}
		roles := a.rolesFromGroups(claims.Groups)
		name := claims.Name
		if name == "" {
			name = email
		}
		tid, terr := a.Svc.DefaultTenant(ctx)
		if terr != nil {
			oidcFail(w, r, terr.Error())
			return
		}
		if err := a.Svc.Store.CreateFederatedUser(ctx, tid, email, name, roles); err != nil {
			oidcFail(w, r, "could not create an account: "+err.Error())
			return
		}
		u, err = a.Svc.Store.UserByEmail(ctx, email)
		if err != nil {
			oidcFail(w, r, err.Error())
			return
		}
		a.auditSystem(ctx, "user.created_via_oidc", "app_user", u.ID,
			email+" as "+strings.Join(roles, ","))
	default:
		// Existing account. Roles are refreshed from the provider only
		// when a mapping is configured; otherwise local roles stand, so
		// an operator can grant someone more here without the next
		// sign-in taking it away.
		if len(a.OIDC.RoleMap) > 0 {
			roles := a.rolesFromGroups(claims.Groups)
			if err := a.Svc.Store.SetUserRoles(ctx, u.TenantID, u.ID, roles); err == nil {
				u.Roles = roles
			}
		}
	}

	// MFA is already satisfied: the provider performed the authentication,
	// including whatever second factor it enforces. Requiring a local TOTP
	// on top would be asking the person to prove themselves twice to two
	// systems that both already trust each other.
	a.startSession(w, r, u, true)
	a.Svc.Store.RecordLogin(ctx, email, clientIP(r), true, "oidc")
	http.Redirect(w, r, "/", http.StatusFound)
}

// rolesFromGroups maps provider groups onto local roles.
//
// Unmapped groups are ignored rather than refused: a directory has
// hundreds of groups and only a few mean anything here. Someone whose
// groups map to nothing gets the default, which is the least privileged
// role unless an operator says otherwise.
func (a *API) rolesFromGroups(groups []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		role, ok := a.OIDC.RoleMap[strings.ToLower(strings.TrimSpace(g))]
		if ok && !auth.KnownRole(role) {
			// A typo in the map would otherwise create a role that grants
			// nothing and looks deliberate.
			continue
		}
		if ok && !seen[role] {
			seen[role] = true
			out = append(out, role)
		}
	}
	if len(out) == 0 {
		out = append(out, a.OIDC.DefaultRoles...)
	}
	if len(out) == 0 {
		out = []string{"viewer"}
	}
	return out
}

// oidcFail sends the person back to the sign-in screen with something they
// can act on, rather than a bare JSON error in a browser tab.
func oidcFail(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/?oidc_error="+urlEncode(msg), http.StatusFound)
}

func urlEncode(s string) string {
	return strings.NewReplacer(" ", "%20", "&", "%26", "?", "%3F", "#", "%23",
		"+", "%2B", "\n", " ", "\r", " ").Replace(s)
}

var errNoOIDC = errors.New("single sign-on is not configured")

// oidcStatus tells the sign-in screen whether to offer the button.
func (a *API) oidcStatus(w http.ResponseWriter, r *http.Request) {
	if a.OIDC == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": true, "label": a.OIDC.Label,
	})
}

var _ = errNoOIDC
var _ = store.User{}

// auditSystem records something done without a request actor, such as an
// account created during a federated sign-in.
func (a *API) auditSystem(ctx context.Context, action, objType string, id int64, detail string) {
	tid, err := a.Svc.DefaultTenant(ctx)
	if err != nil {
		return
	}
	a.Svc.Store.RecordAudit(ctx, tid, "oidc", "system", action, objType, id, detail)
}
