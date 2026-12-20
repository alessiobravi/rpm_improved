package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// TestPatchHostRefusesWhatItCannotChange guards the narrow host PATCH
// against reporting a change it did not make.
//
// It decoded leniently and then answered, unconditionally,
// {"id":N,"pending_apply":true}. So PATCH {"client_max_body_size":
// 1048576} wrote nothing, returned 200, and said an apply was pending.
// Nothing in that response is false on its face -- the host does have
// that id -- and nothing in it is true either.
//
// The cost was not the ignored field. It was that a verification of an
// unrelated fix read this response, believed a change had been
// recorded, watched a later cancel "revert" a value that had never been
// set, and concluded the fix worked. A lenient decoder turned a test
// into a story.
//
// These cases need no database: the refusal happens before the tenant
// is resolved and before any store call. The accepting path is covered
// on the lab, where a real PATCH now answers with what the planner
// actually says rather than a constant.
func TestPatchHostRefusesWhatItCannotChange(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "a field that belongs to the full host editor",
			body: `{"client_max_body_size": 1048576}`,
			want: "client_max_body_size",
		},
		{
			name: "a misspelling of a field it does own",
			body: `{"enable": false}`,
			want: "enable",
		},
		{
			name: "something it can change, next to something it cannot",
			body: `{"enabled": false, "client_max_body_size": 1}`,
			want: "client_max_body_size",
		},
		{
			name: "no change requested at all",
			body: `{}`,
			want: "nothing to change",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := &API{}
			r := httptest.NewRequest(http.MethodPatch, "/api/v1/hosts/1", strings.NewReader(c.body))
			r.SetPathValue("id", "1")
			r = signedIn(r)
			w := httptest.NewRecorder()

			// A lenient decoder does not fail here: it runs on into the
			// tenant lookup and the planner, which on a bare API is a nil
			// dereference. Catching it turns an unexplained SIGSEGV into
			// the sentence describing what went wrong.
			if p := call(a, w, r); p != nil {
				t.Fatalf("accepted %s and carried on past the decoder into the "+
					"service layer (%v); a field this endpoint does not own has "+
					"to be refused before anything else happens", c.body, p)
			}

			if w.Code != http.StatusBadRequest {
				t.Fatalf("answered %d for %s; a change that will not happen must not "+
					"report success", w.Code, c.body)
			}
			var out map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("response is not the usual error object: %v", err)
			}
			if !strings.Contains(out["error"], c.want) {
				t.Errorf("message %q does not name %q, so the caller cannot tell "+
					"what was wrong", out["error"], c.want)
			}
		})
	}
}

// The response must not contain a pending_apply claim when the request
// was refused: an error carrying a pending flag is how this went wrong
// in the first place.
func TestRefusedPatchMakesNoClaimAboutApplying(t *testing.T) {
	a := &API{}
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/hosts/1",
		strings.NewReader(`{"client_max_body_size": 1}`))
	r.SetPathValue("id", "1")
	r = signedIn(r)
	w := httptest.NewRecorder()

	if p := call(a, w, r); p != nil {
		t.Fatalf("accepted an unknown field and ran on into the service layer (%v)", p)
	}

	if strings.Contains(w.Body.String(), "pending_apply") {
		t.Errorf("a refused change still mentions pending_apply: %s", w.Body.String())
	}
}

// call runs the handler and returns whatever it panicked with, or nil.
// These cases are meant to stop at the decoder, so reaching code that
// needs a live service is itself the failure being tested for.
func call(a *API, w http.ResponseWriter, r *http.Request) (p any) {
	defer func() { p = recover() }()
	a.patchHost(w, r)
	return nil
}

// signedIn gives a request an identity with the permissions this
// endpoint needs.
//
// It did not need one before: patchHost checked nothing, so a request
// with nobody behind it reached the decoder and these cases asserted on
// what the decoder said. Then a read-only account was found changing a
// live site's WAF mode through exactly this endpoint, the gate went in,
// and every case here started answering 403 -- correctly. An
// unidentified caller must not be told which fields exist.
//
// owner, because the WAF fields now take policy.write as well: the
// permission a viewer lacked when it turned protection off.
func signedIn(r *http.Request) *http.Request {
	u := &store.User{ID: 1, Email: "test@example.invalid", Roles: []string{"owner"}}
	return r.WithContext(context.WithValue(r.Context(), userKey, u))
}
