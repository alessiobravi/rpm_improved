package acme

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

// TestCertIDMatchesLetsEncrypt pins the ARI identifier against a real
// certificate and the value Let's Encrypt itself accepted for it.
//
// The identifier is the whole protocol: get the base64url padding or
// the serial encoding wrong and the CA returns 404, which is
// indistinguishable from "no hint available" and would silently leave
// every renewal on the fallback schedule forever.
func TestCertIDMatchesLetsEncrypt(t *testing.T) {
	raw, err := os.ReadFile("testdata/live.pem")
	if err != nil {
		t.Skip("no live certificate fixture")
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("fixture is not PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := certID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	// The value Let's Encrypt itself answered 200 for, against this
	// exact certificate. Pinned rather than recomputed, so a change to
	// the encoding fails here instead of silently turning every
	// renewal hint into a 404 that reads as "no hint available".
	const want = "uyDKRwv-1-Wc-Y8JKqOMN0WxvNg.BrRe0iqNVoK9fLzRIZDvM-nu"
	if got != want {
		t.Fatalf("certID = %q, want %q", got, want)
	}
}

func TestRenewAfterARIPrefersTheEarlier(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	ours := RenewAfter(nb, na) // day 60

	// A window that opens before our own date must win.
	early := &RenewalWindow{Start: nb.Add(40 * 24 * time.Hour), End: nb.Add(42 * 24 * time.Hour)}
	got, _ := RenewAfterARI(nb, na, early, "abc")
	if !got.Before(ours) {
		t.Fatalf("an earlier CA window should pull renewal forward: got %s, ours %s", got, ours)
	}

	// A window that opens after it must NOT push us later: the margin
	// exists so a failed renewal can be noticed and fixed, and a
	// server does not get to spend it.
	late := &RenewalWindow{Start: nb.Add(80 * 24 * time.Hour), End: nb.Add(85 * 24 * time.Hour)}
	got2, why := RenewAfterARI(nb, na, late, "abc")
	if !got2.Equal(ours) {
		t.Fatalf("a later CA window must not delay renewal: got %s, ours %s (%s)", got2, ours, why)
	}

	// No hint at all falls back cleanly.
	got3, _ := RenewAfterARI(nb, na, nil, "abc")
	if !got3.Equal(ours) {
		t.Fatalf("without a hint we keep our own schedule")
	}
}

// TestPickWithinWindowSpreads checks the herd is actually spread, and
// that one certificate always lands on the same moment.
func TestPickWithinWindowSpreads(t *testing.T) {
	w := RenewalWindow{
		Start: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 6, 3, 0, 0, 0, 0, time.UTC),
	}
	seen := map[time.Time]bool{}
	for _, s := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		got := PickWithinWindow(w, s)
		if got.Before(w.Start) || got.After(w.End) {
			t.Fatalf("serial %s fell outside the window: %s", s, got)
		}
		seen[got] = true
	}
	if len(seen) < 6 {
		t.Fatalf("only %d distinct times for 8 certificates; the herd is not spread", len(seen))
	}
	if PickWithinWindow(w, "42") != PickWithinWindow(w, "42") {
		t.Fatal("the same certificate must get the same moment on every boot")
	}
}
