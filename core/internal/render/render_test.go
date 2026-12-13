package render

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

func host(id int64, mode string, enabled bool) model.ProxyHost {
	return model.ProxyHost{
		ID: id, Domains: []string{"h.example.com"}, ListenPort: 80, Scheme: "http",
		Enabled: enabled, Websockets: true, ClientMaxBodySize: "1m",
		Upstream: model.Upstream{
			Name: "u", BalanceMethod: "round_robin", Keepalive: 32, MaxFails: 3, FailTimeoutS: 10,
			Servers: []model.UpstreamServer{{Host: "app", Port: 8080, Weight: 1}},
		},
		WAF: model.WAFPolicy{Mode: mode, MinConfidence: "high"},
	}
}

func fileBody(t *testing.T, r *Result, path string) string {
	t.Helper()
	for _, f := range r.Files {
		if f.Path == path {
			return string(f.Body)
		}
	}
	t.Fatalf("bundle has no %s (has: %v)", path, paths(r))
	return ""
}

func paths(r *Result) []string {
	var p []string
	for _, f := range r.Files {
		p = append(p, f.Path)
	}
	return p
}

func TestBundleContainsEverythingANodeNeeds(t *testing.T) {
	r, err := Render(model.Bundle{Revision: 7, Hosts: []model.ProxyHost{host(1, "prevent", true)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nginx.conf", "conf.d/00-probe.conf", "conf.d/host-1.conf", "appsec/local_policy.yaml"} {
		fileBody(t, r, want)
	}
	if r.SHA256 == "" {
		t.Fatal("no content digest")
	}
}

// The attachment must be the first directive; nginx refuses load_module later.
func TestAttachmentIsLoadedFirst(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{host(1, "prevent", true)}})
	conf := fileBody(t, r, "nginx.conf")
	for _, line := range strings.Split(conf, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !strings.HasPrefix(l, "load_module") {
			t.Fatalf("first directive is %q, want load_module", l)
		}
		break
	}
}

// ADR-011: a `return`-based probe is answered in the rewrite phase, before the
// attachment inspects, so a `return` would answer before inspection ran.
func TestProbeIsServedAsAFileNotAReturn(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{host(1, "prevent", true)}})
	probe := fileBody(t, r, "conf.d/00-probe.conf")
	if strings.Contains(probe, "return 200") {
		t.Fatal("probe uses `return`, which is never inspected by the WAF")
	}
	if !strings.Contains(probe, "try_files") {
		t.Fatal("probe should serve a real file so it reaches the access phase")
	}
	if !strings.Contains(probe, "listen 127.0.0.1:") {
		t.Fatal("probe must be bound to loopback only")
	}
}

// ADR-010: v1beta2 parses and never enforces under Docker with agent 1.1.36.
func TestPolicyIsV1Beta1(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{host(1, "prevent", true)}})
	pol := fileBody(t, r, "appsec/local_policy.yaml")
	if strings.Contains(pol, "apiVersion: v1beta2") {
		t.Fatal("rendered a v1beta2 policy, which parses but never enforces")
	}
	for _, want := range []string{"custom-response:", "web-attacks:", "override-mode: prevent"} {
		if !strings.Contains(pol, want) {
			t.Fatalf("policy missing %q (v1beta1 uses kebab-case)", want)
		}
	}
}

// Premium-only practices must render inactive rather than silently doing nothing.
func TestPremiumPracticesRenderInactive(t *testing.T) {
	h := host(1, "prevent", true)
	h.WAF.AntiBot, h.WAF.SchemaValidation = true, true
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{h}})
	pol := fileBody(t, r, "appsec/local_policy.yaml")
	for _, section := range []string{"openapi-schema-validation", "anti-bot"} {
		idx := strings.Index(pol, section)
		if idx < 0 {
			t.Fatalf("policy missing %s", section)
		}
		if !strings.Contains(pol[idx:idx+200], "override-mode: inactive") {
			t.Fatalf("%s should be inactive: it is Premium Edition upstream", section)
		}
	}
}

func TestStrictestModeWins(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{
		host(1, "detect", true), host(2, "prevent", true), host(3, "inactive", true),
	}})
	if pol := fileBody(t, r, "appsec/local_policy.yaml"); !strings.Contains(pol, "mode: prevent") {
		t.Fatal("bundle policy should take the strictest mode among enabled hosts")
	}
}

func TestDisabledHostsAreNotRendered(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{
		host(1, "prevent", true), host(2, "prevent", false),
	}})
	for _, p := range paths(r) {
		if p == "conf.d/host-2.conf" {
			t.Fatal("a disabled host was rendered")
		}
	}
}

func TestOneSiteCanOptOutOfReputation(t *testing.T) {
	// The fleet switch and the host switch are different questions.
	// The reason this exists is a site behind a CDN, whose egress
	// addresses collect bans earned by other people's traffic --
	// turning CrowdSec off fleet-wide to rescue it is how the other
	// forty stop being protected.
	on := host(1, "prevent", true)
	on.CrowdSecEnabled = true
	off := host(2, "prevent", true)
	off.CrowdSecEnabled = false

	r, err := Render(model.Bundle{
		Revision: 1,
		CrowdSec: model.CrowdSecConfig{Enabled: true},
		Hosts:    []model.ProxyHost{on, off},
	})
	if err != nil {
		t.Fatal(err)
	}
	if b := fileBody(t, r, "conf.d/host-1.conf"); !strings.Contains(b, "$cs_ban") {
		t.Error("a site that wants reputation checking did not get it")
	}
	if b := fileBody(t, r, "conf.d/host-2.conf"); strings.Contains(b, "$cs_ban") {
		t.Error("a site that opted out is still being checked")
	}
}

func TestAHostCannotTurnReputationOnByItself(t *testing.T) {
	// The host flag narrows the fleet setting; it never widens it.
	h := host(1, "prevent", true)
	h.CrowdSecEnabled = true
	r, err := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{h}})
	if err != nil {
		t.Fatal(err)
	}
	if b := fileBody(t, r, "conf.d/host-1.conf"); strings.Contains(b, "$cs_ban") {
		t.Error("reputation was checked with CrowdSec off for the fleet")
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	in := model.Bundle{Revision: 1, Hosts: []model.ProxyHost{host(2, "prevent", true), host(1, "detect", true)}}
	a, _ := Render(in)
	b, _ := Render(in)
	if a.SHA256 != b.SHA256 {
		t.Fatal("same input produced different digests; a no-op revision would look like a change")
	}
}

func TestTarGzRoundTrips(t *testing.T) {
	r, _ := Render(model.Bundle{Revision: 1, Hosts: []model.ProxyHost{host(1, "prevent", true)}})
	blob, err := TarGz(r)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[h.Name] = true
	}
	if !seen["nginx.conf"] {
		t.Fatal("archive has no nginx.conf; the agent rejects such a bundle")
	}
}
