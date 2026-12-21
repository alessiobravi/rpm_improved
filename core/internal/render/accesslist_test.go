package render

import (
	"strings"
	"testing"

	"github.com/alessiobravi/rpm_improved/core/internal/model"
)

// An access list must RENDER.
//
// This is not a subtle property, and it shipped broken in 0.9.0, 0.9.1
// and 0.9.2: the template read .GlobalAllowlist from the access list,
// which does not carry it. text/template resolves a field when the
// template is EXECUTED, not when it is parsed, so nothing failed until
// an installation had its first access list -- and from then on every
// apply failed, including applies that had nothing to do with it.
//
// There was no test here at all. The end-to-end suite would have caught
// it, and did, the first time it was run after the fixture it depends on
// could be built from an empty database again.
func TestAnAccessListRenders(t *testing.T) {
	al := model.AccessList{
		ID: 1, Name: "staff only", SatisfyAny: false, PassAuth: false,
		Auths:   []model.AccessListAuth{{Username: "staff", PasswordHash: "x"}},
		Clients: []model.AccessListClient{{Directive: "allow", Address: "172.18.0.0/16"}},
	}
	h := host(1, "prevent", true)
	h.AccessList = &al
	r, err := Render(model.Bundle{
		Revision: 1, Hosts: []model.ProxyHost{h}, AccessLists: []model.AccessList{al},
	})
	if err != nil {
		t.Fatalf("rendering an access list failed: %v", err)
	}
	if r == nil {
		t.Fatal("no result")
	}
}

// The global allowlist is the reason the template wanted that field: an
// address trusted everywhere must be trusted through an access list too,
// or turning one on locks out the very operators who are allowed in.
func TestTheGlobalAllowlistReachesTheAccessList(t *testing.T) {
	al := model.AccessList{
		ID: 1, Name: "staff only",
		Clients: []model.AccessListClient{{Directive: "deny", Address: "all"}},
	}
	h := host(1, "prevent", true)
	h.AccessList = &al
	r, err := Render(model.Bundle{
		Revision: 1, Hosts: []model.ProxyHost{h},
		GlobalAllowlist: []string{"203.0.113.7/32", "198.51.100.0/24"},
		AccessLists:     []model.AccessList{al},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var found string
	for _, f := range r.Files {
		if strings.Contains(string(f.Body), "203.0.113.7/32") {
			found = f.Path
			break
		}
	}
	if found == "" {
		var all []string
		for _, f := range r.Files {
			all = append(all, f.Path)
		}
		t.Fatalf("the global allowlist reached no rendered file; files: %v", all)
	}
	for _, f := range r.Files {
		if f.Path == found {
			b := string(f.Body)
			if !strings.Contains(b, "allow 203.0.113.7/32;") {
				t.Errorf("%s does not allow the first entry:\n%s", found, b)
			}
			if !strings.Contains(b, "allow 198.51.100.0/24;") {
				t.Errorf("%s does not allow the second entry:\n%s", found, b)
			}
		}
	}
}

// An access list with no global allowlist must still render: the range
// over an empty slice has to be a no-op, not an error.
func TestAnAccessListRendersWithNoGlobalAllowlist(t *testing.T) {
	al := model.AccessList{ID: 1, Name: "open"}
	h := host(1, "prevent", true)
	h.AccessList = &al
	if _, err := Render(model.Bundle{
		Revision: 1, Hosts: []model.ProxyHost{h}, AccessLists: []model.AccessList{al},
	}); err != nil {
		t.Fatalf("render with no global allowlist: %v", err)
	}
}
