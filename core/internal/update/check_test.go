package update

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const releases = `[
 {"tag_name":"v0.6.0","name":"0.6.0","body":"Six.","html_url":"u6","published_at":"2026-12-01T00:00:00Z"},
 {"tag_name":"v0.7.0-rc1","name":"rc","body":"Not final.","html_url":"u7","published_at":"2026-12-02T00:00:00Z","prerelease":true},
 {"tag_name":"v0.9.9","name":"draft","body":"Unpublished.","html_url":"u9","published_at":"2026-12-03T00:00:00Z","draft":true},
 {"tag_name":"v0.5.0","name":"0.5.0","body":"Five.","html_url":"u5","published_at":"2026-11-01T00:00:00Z"},
 {"tag_name":"v0.4.1","name":"0.4.1","body":"Current.","html_url":"u4","published_at":"2026-10-01T00:00:00Z"}
]`

func serve(t *testing.T, body string, code int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
}

// The checker builds its URL from api.github.com, so point it at a
// test server by overriding the host it was given.
func checkerAt(srv *httptest.Server, installed string) *Checker {
	c := New("owner/repo", installed, true)
	c.base = srv.URL
	return c
}

func TestFindsNewerReleasesOnly(t *testing.T) {
	srv := serve(t, releases, 200)
	defer srv.Close()
	c := checkerAt(srv, "0.4.1")
	c.once(context.Background())
	st := c.Get()

	if !st.Available {
		t.Fatalf("expected an update, got %+v", st)
	}
	if st.Latest != "0.6.0" {
		t.Errorf("latest = %q, want 0.6.0", st.Latest)
	}
	// Newest first, prerelease and draft excluded, current excluded.
	var got []string
	for _, r := range st.Releases {
		got = append(got, r.Version)
	}
	if strings.Join(got, ",") != "0.6.0,0.5.0" {
		t.Errorf("releases = %v, want [0.6.0 0.5.0]", got)
	}
}

func TestUpToDate(t *testing.T) {
	srv := serve(t, releases, 200)
	defer srv.Close()
	c := checkerAt(srv, "0.6.0")
	c.once(context.Background())
	if st := c.Get(); st.Available || len(st.Releases) != 0 {
		t.Errorf("expected no update, got %+v", st)
	}
}

// A failed check must not be reported as being up to date.
func TestFailureKeepsPreviousAnswer(t *testing.T) {
	ok := serve(t, releases, 200)
	c := checkerAt(ok, "0.4.1")
	c.once(context.Background())
	ok.Close()

	bad := serve(t, "nope", 500)
	defer bad.Close()
	c.base = bad.URL
	c.once(context.Background())

	st := c.Get()
	if !st.Available || st.Latest != "0.6.0" {
		t.Errorf("a failed check lost the previous answer: %+v", st)
	}
	if st.Note == "" {
		t.Error("a failed check should say so")
	}
}

// A build with no version is never told it is behind.
func TestNoVersionNeverOffersAnUpgrade(t *testing.T) {
	srv := serve(t, releases, 200)
	defer srv.Close()
	c := checkerAt(srv, "dev")
	c.once(context.Background())
	if st := c.Get(); st.Available {
		t.Errorf("a versionless build was offered an upgrade: %+v", st)
	}
}
