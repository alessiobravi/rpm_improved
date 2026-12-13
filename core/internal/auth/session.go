package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"
)

const CookieName = "rpm_session"

// Set once at startup from RPM_SESSION_MAX and RPM_SESSION_IDLE. Variables
// rather than constants so the values in the documentation are the values in
// force, instead of two numbers that drift apart.
var (
	SessionTTL = 12 * time.Hour
	IdleTTL    = 2 * time.Hour
)

// NewToken returns a session token and the hash to store. The plaintext goes to
// the browser once and is never persisted, so a database dump yields no usable
// sessions.
func NewToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// SetCookie writes the session cookie. Secure is set whenever the request
// arrived over TLS, directly or through a proxy that says so, so a deployment
// behind our own nginx still gets a Secure cookie.
func SetCookie(w http.ResponseWriter, r *http.Request, token string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: token, Path: "/",
		HttpOnly: true, Secure: isTLS(r), SameSite: http.SameSiteLaxMode,
		Expires: time.Now().Add(ttl),
	})
}

func ClearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/",
		HttpOnly: true, Secure: isTLS(r), SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

func isTLS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}
