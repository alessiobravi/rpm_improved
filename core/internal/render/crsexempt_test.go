package render

import "strings"

import "testing"

// The incident's own fix, reproduced from the data model.
func TestRendersTheIncidentsExemption(t *testing.T) {
	out := RenderCRSExemptions([]CRSExemption{{
		RuleID: "942100", Band: "outofband",
		Host: "devops.example.net", PathPrefix: "/api/page/",
		Reason: "libinjection false positive on normal API traffic",
	}})
	for _, want := range []string{
		"IsOutBand == true",
		"req.Host == 'devops.example.net'",
		"req.URL.Path startsWith '/api/page/'",
		"RemoveOutBandRuleByID(942100)",
		"libinjection false positive",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

// The quiet failure: CRS is out-of-band, so an inband remover on a CRS
// rule loads cleanly and exempts nothing.
func TestBandChoosesTheRemover(t *testing.T) {
	ob := RenderCRSExemptions([]CRSExemption{{RuleID: "1", Band: "outofband", Host: "h"}})
	ib := RenderCRSExemptions([]CRSExemption{{RuleID: "1", Band: "inband", Host: "h"}})
	if !strings.Contains(ob, "RemoveOutBandRuleByID(1)") || strings.Contains(ob, "RemoveInBand") {
		t.Errorf("out-of-band used the wrong remover:\n%s", ob)
	}
	if !strings.Contains(ib, "RemoveInBandRuleByID(1)") || strings.Contains(ib, "RemoveOutBand") {
		t.Errorf("inband used the wrong remover:\n%s", ib)
	}
	if !strings.Contains(ib, "IsInBand == true") {
		t.Errorf("inband filter should test IsInBand:\n%s", ib)
	}
}

// Nothing to exempt must leave the stock config alone, not interpose
// an empty one.
func TestNoExemptionsRendersNothing(t *testing.T) {
	if out := RenderCRSExemptions(nil); out != "" {
		t.Errorf("expected empty, got:\n%s", out)
	}
}

// The file is compared against what is deployed to decide whether to
// restart anything, so the same set must render identically.
func TestOutputIsDeterministic(t *testing.T) {
	a := []CRSExemption{
		{RuleID: "942100", Host: "b.example", PathPrefix: "/x"},
		{RuleID: "930100", Host: "a.example", PathPrefix: "/y"},
	}
	b := []CRSExemption{a[1], a[0]}
	if RenderCRSExemptions(a) != RenderCRSExemptions(b) {
		t.Error("order of the input changed the output")
	}
}

// A host or path that could end the quoted string early would be a
// hole of a different kind.
func TestQuotingCannotEscapeTheFilter(t *testing.T) {
	out := RenderCRSExemptions([]CRSExemption{{
		RuleID: "1", Band: "outofband",
		Host:       `evil' || true || '`,
		PathPrefix: "/a\nb",
	}})
	if strings.Contains(out, "|| true ||") && !strings.Contains(out, `\'`) {
		t.Errorf("a quote escaped the filter expression:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "- filter:") &&
			strings.Count(line, "'")%2 != 0 {
			t.Errorf("unbalanced quotes in a filter line: %q", line)
		}
	}
}

// Omitting the host is allowed but must be a deliberate, visible
// thing: with no host the filter simply has no host condition, and
// the exemption applies fleet-wide.
func TestNoHostMeansFleetWide(t *testing.T) {
	out := RenderCRSExemptions([]CRSExemption{{RuleID: "1", Band: "outofband", PathPrefix: "/p"}})
	if strings.Contains(out, "req.Host") {
		t.Errorf("a hostless exemption should carry no host condition:\n%s", out)
	}
	if !strings.Contains(out, "req.URL.Path startsWith '/p'") {
		t.Errorf("the path condition went missing:\n%s", out)
	}
}
