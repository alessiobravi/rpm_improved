package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func targz(t *testing.T, files map[string]string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

func newMgr(t *testing.T) *Manager {
	t.Helper()
	m := New(t.TempDir())
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStageAndActivate(t *testing.T) {
	m := newMgr(t)
	if err := m.Stage(1, targz(t, map[string]string{
		"nginx.conf":       "events{}\nhttp{}\n",
		"conf.d/site.conf": "server { listen 80; }",
	})); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if got := m.Staged(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("staged = %v, want [1]", got)
	}
	prev, err := m.Activate(1)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if prev != 0 {
		t.Fatalf("previous = %d, want 0 on first activation", prev)
	}
	if m.Current() != 1 {
		t.Fatalf("current = %d, want 1", m.Current())
	}
	// current must resolve to real content, not a dangling link
	b, err := os.ReadFile(filepath.Join(m.Root, "current", "conf.d", "site.conf"))
	if err != nil || !strings.Contains(string(b), "listen 80") {
		t.Fatalf("current/conf.d/site.conf = %q, %v", b, err)
	}
}

func TestActivateTracksPreviousForRollback(t *testing.T) {
	m := newMgr(t)
	for _, rev := range []int64{1, 2} {
		if err := m.Stage(rev, targz(t, map[string]string{"nginx.conf": "events{}"})); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Activate(rev); err != nil {
			t.Fatal(err)
		}
	}
	if m.Current() != 2 || m.Previous() != 1 {
		t.Fatalf("current=%d previous=%d, want 2 and 1", m.Current(), m.Previous())
	}
	// Rolling back to an already-promoted revision must work even though its
	// staging directory is gone.
	if _, err := m.Activate(1); err != nil {
		t.Fatalf("rollback to 1: %v", err)
	}
	if m.Current() != 1 {
		t.Fatalf("current = %d after rollback, want 1", m.Current())
	}
}

// A bundle arrives over the network. Entries that escape the destination are a
// node takeover, so they must be rejected rather than sanitised.
func TestStageRejectsPathTraversal(t *testing.T) {
	for _, name := range []string{"../escape.conf", "a/../../escape.conf", "/etc/nginx/nginx.conf"} {
		m := newMgr(t)
		err := m.Stage(1, targz(t, map[string]string{name: "pwned", "nginx.conf": "events{}"}))
		if err == nil {
			t.Fatalf("entry %q was accepted; want rejection", name)
		}
		if _, statErr := os.Stat(filepath.Join(filepath.Dir(m.Root), "escape.conf")); statErr == nil {
			t.Fatalf("entry %q escaped the destination", name)
		}
	}
}

func TestStageRequiresNginxConf(t *testing.T) {
	m := newMgr(t)
	if err := m.Stage(1, targz(t, map[string]string{"conf.d/x.conf": "server{}"})); err == nil {
		t.Fatal("bundle without nginx.conf was accepted")
	}
}

func TestPruneKeepsCurrentAndPrevious(t *testing.T) {
	m := newMgr(t)
	for rev := int64(1); rev <= 6; rev++ {
		if err := m.Stage(rev, targz(t, map[string]string{"nginx.conf": "events{}"})); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Activate(rev); err != nil {
			t.Fatal(err)
		}
	}
	m.Prune(2)
	got := m.Bundles()
	if len(got) > 3 {
		t.Fatalf("bundles after prune = %v, want at most 3", got)
	}
	for _, must := range []int64{m.Current(), m.Previous()} {
		if !contains(got, must) {
			t.Fatalf("prune removed revision %d which is still referenced", must)
		}
	}
}

func contains(xs []int64, x int64) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
