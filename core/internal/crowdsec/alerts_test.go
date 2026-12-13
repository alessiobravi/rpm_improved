package crowdsec

import "testing"

func TestSplitIDsReadsEveryShapeCrowdSecWrites(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		has  string
	}{
		{`["942100","949110"]`, 2, "942100"},
		{`[942100, 949110]`, 2, "949110"},
		{"942100,949110", 2, "942100"},
		{"942100 949110", 2, "949110"},
		{"942100", 1, "942100"},
		{"", 0, ""},
		{"   ", 0, ""},
	} {
		got := splitIDs(c.in)
		if len(got) != c.want {
			t.Errorf("splitIDs(%q) = %v, want %d ids", c.in, got, c.want)
			continue
		}
		if c.has != "" {
			found := false
			for _, g := range got {
				if g == c.has {
					found = true
				}
			}
			if !found {
				t.Errorf("splitIDs(%q) = %v, missing %s", c.in, got, c.has)
			}
		}
	}
}

func TestKnownRulesCarryTheirReputation(t *testing.T) {
	r := describe("942100")
	if r.Name == "" || r.Note == "" {
		t.Fatal("942100 must say what it is and that it cries wolf")
	}
	// The whole point: an operator reading this should not take the rule
	// id as a verdict.
	if !contains(r.Note, "false positive") {
		t.Errorf("942100's note should say it is a false-positive generator, got %q", r.Note)
	}
	// An unknown rule is reported, not hidden.
	if u := describe("999999"); u.ID != "999999" {
		t.Errorf("unknown rule lost its id: %+v", u)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
