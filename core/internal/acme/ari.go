package acme

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// RenewalWindow is what the CA suggests, per RFC 9773 (ACME Renewal
// Information).
type RenewalWindow struct {
	Start          time.Time
	End            time.Time
	ExplanationURL string
}

// certID builds the ARI identifier: the certificate's Authority Key
// Identifier and its serial, each base64url with no padding, joined by
// a dot.
func certID(leaf *x509.Certificate) (string, error) {
	aki := leaf.AuthorityKeyId
	if len(aki) == 0 {
		// Without an AKI there is nothing to ask about. Rather than
		// send a malformed identifier and read whatever comes back,
		// say so and let the caller fall back.
		return "", fmt.Errorf("certificate carries no authority key identifier")
	}
	serial, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		return "", err
	}
	// asn1.Marshal wraps it in a tag and length; ARI wants the raw
	// INTEGER contents.
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(serial, &raw); err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(aki) + "." + enc.EncodeToString(raw.Bytes), nil
}

// FetchRenewalWindow asks the CA when it would like this certificate
// replaced.
//
// Unauthenticated GET, no account key, no nonce -- which is why this is
// hand-rolled rather than waiting for x/crypto/acme to grow it.
func FetchRenewalWindow(ctx context.Context, hc *http.Client, directoryURL string,
	leaf *x509.Certificate) (*RenewalWindow, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directoryURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	var dir struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	err = json.NewDecoder(resp.Body).Decode(&dir)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if dir.RenewalInfo == "" {
		return nil, fmt.Errorf("this CA publishes no renewalInfo endpoint")
	}
	id, err := certID(leaf)
	if err != nil {
		return nil, err
	}
	u := dir.RenewalInfo
	if u[len(u)-1] != '/' {
		u += "/"
	}
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, u+id, nil)
	if err != nil {
		return nil, err
	}
	resp2, err := hc.Do(req2)
	if err != nil {
		return nil, err
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("renewalInfo returned %s", resp2.Status)
	}
	var body struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
		ExplanationURL string `json:"explanationURL"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&body); err != nil {
		return nil, err
	}
	if body.SuggestedWindow.Start.IsZero() || !body.SuggestedWindow.End.After(body.SuggestedWindow.Start) {
		return nil, fmt.Errorf("renewalInfo returned an unusable window")
	}
	return &RenewalWindow{
		Start: body.SuggestedWindow.Start, End: body.SuggestedWindow.End,
		ExplanationURL: body.ExplanationURL,
	}, nil
}

// PickWithinWindow chooses a moment inside the CA's window, spread
// deterministically by serial.
//
// Every certificate issued in the same batch gets the same window, so
// renewing at its start would send the whole fleet at the CA in one
// burst -- which is the thundering herd ARI exists to avoid. Derived
// from the serial rather than randomly so a restart does not reroll it
// and move the renewal time on every boot.
func PickWithinWindow(w RenewalWindow, serial string) time.Time {
	span := w.End.Sub(w.Start)
	if span <= 0 {
		return w.Start
	}
	sum := sha256.Sum256([]byte(serial))
	off := time.Duration(binary.BigEndian.Uint64(sum[:8]) % uint64(span))
	return w.Start.Add(off)
}

// RenewAfterARI combines the CA's suggestion with our own schedule.
//
// It takes whichever is EARLIER. ARI is allowed to pull a renewal
// forward -- that is the point of it, and a CA signalling early
// replacement usually means a revocation is coming. It is not allowed
// to push one later: a suggestion that we wait longer than two thirds
// of the lifetime would quietly spend the margin that exists so a
// failed renewal can be noticed and fixed, on the word of a server.
func RenewAfterARI(notBefore, notAfter time.Time, w *RenewalWindow, serial string) (time.Time, string) {
	ours := RenewAfter(notBefore, notAfter)
	if w == nil {
		return ours, "two thirds of lifetime; the CA offered no renewal hint"
	}
	theirs := PickWithinWindow(*w, serial)
	if theirs.Before(ours) {
		return theirs, fmt.Sprintf("the CA suggested %s to %s; renewing inside that window",
			w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339))
	}
	return ours, fmt.Sprintf("two thirds of lifetime, which is earlier than the CA's window starting %s",
		w.Start.UTC().Format(time.RFC3339))
}
