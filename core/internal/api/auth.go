package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/auth"
	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

type ctxKey int

const (
	userKey   ctxKey = 1
	tokenKey  ctxKey = 2
	tenantKey ctxKey = 3
)

// Lockout defaults: enough attempts to survive a fat-fingered password, few
// enough that an online guessing run is pointless. Overridden at startup from
// RPM_LOGIN_MAX_ATTEMPTS and RPM_LOGIN_LOCKOUT.
var (
	maxFailures   = 8
	failureWindow = 15 * time.Minute
)

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Real-IP"); h != "" {
		return h
	}
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		return strings.TrimSpace(strings.Split(h, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// bearerToken reads RFC 6750 credentials. Nothing else is accepted: a token in
// a query string lands in access logs, proxy logs and browser history.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func tokenOf(r *http.Request) *store.APIToken {
	t, _ := r.Context().Value(tokenKey).(*store.APIToken)
	return t
}

func userOf(r *http.Request) *store.User {
	u, _ := r.Context().Value(userKey).(*store.User)
	return u
}

// requireAuth rejects anything without a live, MFA-complete session. It also
// enforces a custom-header check on mutations: combined with SameSite=Lax, that
// is enough to stop a cross-site form post, because a browser will not attach
// a custom header to one.
func (a *API) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A machine client authenticates with a bearer token. It has no cookie
		// jar, so a cross-site request cannot borrow its credentials -- which is
		// exactly what the CSRF header defends against. Requiring that header of
		// an API client would be ceremony with no security behind it.
		if tok := bearerToken(r); tok != "" {
			t, tenant, err := a.Svc.Store.TokenAuth(r.Context(), tok, clientIP(r))
			if err != nil {
				fail(w, http.StatusUnauthorized, errors.New("invalid token"))
				return
			}
			need := "read"
			switch r.Method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				need = "write"
			}
			if r.URL.Path == "/api/v1/apply" {
				need = "apply"
			}
			// The source-decision routes take "ban" INSTEAD of "write", so a
			// token made for a SIEM carries one small permission rather than
			// the run of the API. A token that already has write keeps
			// working, because write is the broader claim.
			switch r.URL.Path {
			case "/api/v1/sources/ban", "/api/v1/sources/allow":
				if t.Can("ban") {
					need = "ban"
				}
			}
			if !t.Can(need) {
				fail(w, http.StatusForbidden,
					fmt.Errorf("this token has scopes %v; %q is required here", t.Scopes, need))
				return
			}
			if perr := refusePlatformChange(r.Method, r.URL.Path, false, true); perr != nil {
				fail(w, http.StatusForbidden, perr)
				return
			}
			ctx := context.WithValue(r.Context(), tokenKey, t)
			ctx = context.WithValue(ctx, tenantKey, tenant)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		c, err := r.Cookie(auth.CookieName)
		if err != nil || c.Value == "" {
			fail(w, http.StatusUnauthorized, errors.New("not signed in"))
			return
		}
		sess, u, err := a.Svc.Store.SessionByToken(r.Context(), auth.HashToken(c.Value), auth.IdleTTL)
		if err != nil {
			auth.ClearCookie(w, r)
			fail(w, http.StatusUnauthorized, errors.New("session expired"))
			return
		}
		if !sess.MFADone {
			fail(w, http.StatusForbidden, errors.New("second factor required"))
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
			if r.Header.Get("X-RPM-CSRF") != "1" {
				fail(w, http.StatusForbidden, errors.New("missing X-RPM-CSRF header"))
				return
			}
		}
		// A password someone else has seen -- one reset from the host -- must not
		// reach the controls. Blocking this only in the interface would leave the
		// API open to anyone who skips it, which makes the gate decoration.
		if u.MustChangePW && !allowedWhilePasswordExpired(r.URL.Path) {
			fail(w, http.StatusForbidden, errors.New("set a new password before continuing"))
			return
		}
		// The tenant comes from the SIGNED-IN USER, not from configuration.
		// Until this line existed, every session resolved to one global
		// tenant: with a single organisation that is invisible, and with
		// two it means everyone sees everything.
		//
		// A platform owner may look at another organisation by asking for
		// it explicitly. Nobody else can, whatever they send.
		tenant := u.TenantID
		if want := r.Header.Get("X-RPM-Organisation"); want != "" {
			id, err := a.Svc.Store.TenantBySlug(r.Context(), want)
			if err != nil {
				fail(w, http.StatusNotFound,
					fmt.Errorf("there is no tenant called %q", want))
				return
			}
			// A platform owner may act anywhere. Everybody else may act
			// in a tenant they BELONG to -- which is now a list, not the
			// single column it used to be, so somebody supporting three
			// customers is one account with one audit trail rather than
			// three accounts nothing can connect.
			if !u.PlatformAdmin {
				_, member, merr := a.Svc.Store.RolesIn(r.Context(), u.ID, id)
				if merr != nil {
					fail(w, http.StatusInternalServerError, merr)
					return
				}
				if !member {
					// Says the same thing whether the tenant exists and
					// they are not in it, or they are guessing names.
					fail(w, http.StatusForbidden,
						errors.New("you are not a member of that tenant"))
					return
				}
			}
			tenant = id
		}

		// What they may do HERE.
		//
		// The role is per tenant: an owner of their own can be read-only
		// in a customer's. Reading the account's roles instead would have
		// carried the first tenant's authority into every other one --
		// the whole point of membership, inverted.
		//
		// A platform owner keeps the account's roles, because they are
		// not a member anywhere and are not meant to be.
		if !u.PlatformAdmin {
			if roles, member, rerr := a.Svc.Store.RolesIn(r.Context(), u.ID, tenant); rerr == nil && member {
				u = u.WithRoles(roles)
			}
		}
		if perr := refusePlatformChange(r.Method, r.URL.Path, u.PlatformAdmin, false); perr != nil {
			fail(w, http.StatusForbidden, perr)
			return
		}
		ctx := context.WithValue(r.Context(), userKey, u)
		ctx = context.WithValue(ctx, tenantKey, tenant)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// allowedWhilePasswordExpired is the short list of things an account with an
// expired password may still do: read who it is, and set a new one.
func allowedWhilePasswordExpired(path string) bool {
	switch path {
	case "/api/v1/auth/password", "/api/v1/auth/me":
		return true
	}
	return false
}

func (a *API) authRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/state", a.authState)
	mux.HandleFunc("POST /api/v1/auth/bootstrap", a.authBootstrap)
	mux.HandleFunc("POST /api/v1/auth/login", a.authLogin)
	mux.HandleFunc("POST /api/v1/auth/totp", a.authTOTP)
	mux.HandleFunc("POST /api/v1/auth/logout", a.authLogout)
}

// authProtected holds the endpoints that need a signed-in user. They must be
// registered on the mux that requireAuth wraps: Go's ServeMux prefers the most
// specific pattern, so an exact path registered on the open mux would win over
// the "/api/v1/" prefix and skip the middleware entirely -- leaving the handler
// to find no user in the context and report "not signed in" to someone who is.
func (a *API) authProtected(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/me", a.authMe)
	mux.HandleFunc("POST /api/v1/auth/totp/enrol", a.totpEnrol)
	mux.HandleFunc("POST /api/v1/auth/totp/confirm", a.totpConfirm)
	mux.HandleFunc("POST /api/v1/auth/password", a.changePassword)
	mux.HandleFunc("GET /api/v1/auth/profile", a.profileGet)
	mux.HandleFunc("PUT /api/v1/auth/profile", a.profileSave)
}

// authState is the only endpoint a signed-out browser needs. It says whether
// the installation still needs its first administrator, and whether this
// browser holds a session that has yet to clear a second factor.
func (a *API) authState(w http.ResponseWriter, r *http.Request) {
	n, err := a.Svc.Store.CountUsers(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	out := map[string]any{"needs_bootstrap": n == 0, "authenticated": false, "mfa_pending": false}

	// Whether to offer passkey sign-in at all.
	//
	// Two conditions, both necessary. WebAuthn only runs in a secure
	// context, so over plain http the button could never work — and a
	// control that cannot work reads as a broken product rather than
	// an unavailable feature. And if nobody has registered one, the
	// browser prompt has nothing to match and fails the same way.
	secure := r.TLS != nil ||
		strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") ||
		strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "127.0.0.1")
	enrolled, _ := a.Svc.Store.AnyPasskeys(r.Context())
	out["passkey_offered"] = secure && enrolled
	out["passkey_secure"] = secure
	out["passkey_enrolled"] = enrolled
	if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
		if sess, u, err := a.Svc.Store.SessionByToken(r.Context(), auth.HashToken(c.Value), auth.IdleTTL); err == nil {
			out["authenticated"] = sess.MFADone
			out["mfa_pending"] = !sess.MFADone
			out["totp_enrolled"] = u.TOTPEnrolled
			if sess.MFADone {
				out["user"] = u
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) authBootstrap(w http.ResponseWriter, r *http.Request) {
	n, err := a.Svc.Store.CountUsers(r.Context())
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if n > 0 {
		// Not "forbidden because you are not an admin" -- there is simply
		// nothing to bootstrap once an account exists.
		fail(w, http.StatusConflict, errors.New("this installation already has users"))
		return
	}
	var body struct{ Name, Email, Password string }
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	tid, err := a.tenant(r)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	u, err := a.Svc.Store.CreateUser(r.Context(), tid, body.Name, body.Email, body.Password, []string{"owner"})
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	a.startSession(w, r, u, true)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (a *API) startSession(w http.ResponseWriter, r *http.Request, u *store.User, mfaDone bool) {
	token, hash, err := auth.NewToken()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Svc.Store.CreateSession(r.Context(), u.ID, hash, auth.SessionTTL,
		clientIP(r), r.UserAgent(), mfaDone); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	auth.SetCookie(w, r, token, auth.SessionTTL)
}

func (a *API) authLogin(w http.ResponseWriter, r *http.Request) {
	var body struct{ Email, Password string }
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	ip := clientIP(r)

	if n, err := a.Svc.Store.RecentFailures(r.Context(), body.Email, ip, failureWindow); err == nil && n >= maxFailures {
		a.Svc.Store.RecordLogin(r.Context(), body.Email, ip, false, "locked out")
		fail(w, http.StatusTooManyRequests, errors.New("too many attempts; try again later"))
		return
	}

	u, err := a.Svc.Store.UserByEmail(r.Context(), body.Email)
	// Same message and roughly the same work either way: an unknown address and
	// a wrong password must be indistinguishable to someone probing for accounts.
	if err != nil || u.Disabled || !auth.VerifyPassword(u.PasswordHash, body.Password) {
		if err == nil && u != nil {
			_ = u
		} else {
			auth.VerifyPassword("$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", body.Password)
		}
		a.Svc.Store.RecordLogin(r.Context(), body.Email, ip, false, "bad credentials")
		fail(w, http.StatusUnauthorized, errors.New("email or password is incorrect"))
		return
	}

	// A session exists before the second factor, but carries no authority: the
	// middleware refuses every protected route until mfa_done is set.
	a.startSession(w, r, u, !u.TOTPEnrolled)
	a.Svc.Store.RecordLogin(r.Context(), body.Email, ip, true, "")
	if !u.TOTPEnrolled {
		a.Svc.Store.NoteLoginSuccess(r.Context(), u.ID, ip)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_required":         u.TOTPEnrolled,
		"must_change_password": u.MustChangePW,
		"user":                 u,
	})
}

func (a *API) authTOTP(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie(auth.CookieName)
	if err != nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	sess, u, err := a.Svc.Store.SessionByToken(r.Context(), auth.HashToken(c.Value), auth.IdleTTL)
	if err != nil {
		fail(w, http.StatusUnauthorized, errors.New("session expired"))
		return
	}
	var body struct{ Code string }
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	ip := clientIP(r)
	if n, err := a.Svc.Store.RecentFailures(r.Context(), u.Email, ip, failureWindow); err == nil && n >= maxFailures {
		fail(w, http.StatusTooManyRequests, errors.New("too many attempts; try again later"))
		return
	}
	if !auth.VerifyTOTP(u.TOTPSecret, body.Code) {
		a.Svc.Store.RecordLogin(r.Context(), u.Email, ip, false, "bad totp")
		fail(w, http.StatusUnauthorized, errors.New("that code is not valid"))
		return
	}
	if err := a.Svc.Store.MarkSessionMFADone(r.Context(), sess.ID); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	a.Svc.Store.NoteLoginSuccess(r.Context(), u.ID, ip)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (a *API) authLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
		_ = a.Svc.Store.DeleteSession(r.Context(), auth.HashToken(c.Value))
	}
	auth.ClearCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *API) authMe(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (a *API) totpEnrol(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	e, err := auth.NewTOTP(u.Email)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	// Stored but NOT marked enrolled: an unconfirmed secret must never be able
	// to lock someone out of their own account.
	if err := a.Svc.Store.SetTOTPSecret(r.Context(), u.ID, e.Secret, false); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (a *API) totpConfirm(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	var body struct{ Code string }
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !auth.VerifyTOTP(u.TOTPSecret, body.Code) {
		fail(w, http.StatusBadRequest, errors.New("that code is not valid; the secret was not enabled"))
		return
	}
	if err := a.Svc.Store.SetTOTPSecret(r.Context(), u.ID, u.TOTPSecret, true); err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"totp_enrolled": true})
}

func (a *API) changePassword(w http.ResponseWriter, r *http.Request) {
	u := userOf(r)
	if u == nil {
		fail(w, http.StatusUnauthorized, errors.New("not signed in"))
		return
	}
	var body struct{ Current, New string }
	if err := decode(r, &body); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !auth.VerifyPassword(u.PasswordHash, body.Current) {
		fail(w, http.StatusUnauthorized, errors.New("current password is incorrect"))
		return
	}
	if err := a.Svc.Store.SetPassword(r.Context(), u.ID, body.New); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	// Every other session dies with the old password. Anything less is theatre.
	_ = a.Svc.Store.DeleteUserSessions(r.Context(), u.ID)
	auth.ClearCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "signed_out": true})
}

// fmtSscan keeps the one numeric parse in this file honest without pulling fmt
// into every handler.
func fmtSscan(s string, out *int64) (int, error) {
	var n int64
	var i int
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int64(c-'0')
	}
	if i == 0 {
		return 0, errors.New("empty")
	}
	*out = n
	return 1, nil
}

// SetLockout applies the configured thresholds. Zero attempts disables lockout
// entirely, which is only sensible when something in front already rate limits.
func SetLockout(attempts int, window time.Duration) {
	maxFailures, failureWindow = attempts, window
}

// profileGet and profileSave are a person's own details.
//
// Roles are reported but never accepted: someone editing their own
// authority is how a privilege check becomes decorative.
func (a *API) profileGet(w http.ResponseWriter, r *http.Request) {
	u, ok := a.person(w, r)
	if !ok {
		return
	}
	p, err := a.Svc.Store.ProfileGet(r.Context(), u.ID)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *API) profileSave(w http.ResponseWriter, r *http.Request) {
	u, ok := a.person(w, r)
	if !ok {
		return
	}
	var in struct {
		Name     string          `json:"name"`
		Email    string          `json:"email"`
		Phone    string          `json:"phone"`
		ShowTips *bool           `json:"show_tips"`
		Windows  json.RawMessage `json:"window_prefs"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if len(in.Windows) > 0 {
		// A handful of coordinate pairs. Anything bigger is not that.
		if len(in.Windows) > 4096 {
			fail(w, http.StatusBadRequest, errors.New("that is too large"))
			return
		}
		if werr := a.Svc.Store.WindowPrefsSave(r.Context(), u.ID, in.Windows); werr != nil {
			fail(w, http.StatusInternalServerError, werr)
			return
		}
		// Moving a window is not a profile edit, so it answers on its
		// own rather than falling through to the identity fields.
		if in.Name == "" && in.Email == "" && in.ShowTips == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
	}
	if in.ShowTips != nil {
		if terr := a.Svc.Store.ShowTipsSave(r.Context(), u.ID, *in.ShowTips); terr != nil {
			fail(w, http.StatusInternalServerError, terr)
			return
		}
		// A preference on its own, with no identity fields alongside it,
		// is the toggle being flipped — not a profile edit.
		if in.Name == "" && in.Email == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
	}
	if err := a.Svc.Store.ProfileSave(r.Context(), u.ID, in.Name, in.Email, in.Phone); err != nil {
		fail(w, status(err), err)
		return
	}
	tid, _ := a.tenant(r)
	a.audit(r, tid, "profile.update", "user", u.ID, in.Email)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
