package api

import (
	"crypto/sha1"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every event.action a shipped Sigma rule matches must be one this
// product emits.
//
// This test exists because the rule it would have caught was the most
// valuable one in the set. rpm-110021, "protection was weakened",
// matched waf.profile.update, exception.create, exception.update and
// waf.mode.update. The product emits NONE of those four. The rule could
// not fire in any release that shipped it, and nothing reported that:
// the manager sees a rule that never matches, this product sees nothing
// at all, and a reviewer reading the file sees four plausible names.
//
// We had already found and fixed the same defect in the 4.x XML rules
// and written a test for those -- then shipped the Sigma rules with
// four dead names instead of one, and told the reviewer who reported it
// that their finding did not match our file. It did. We were reading
// the XML.
func TestSigmaRuleActionsAreReal(t *testing.T) {
	dir := sigmaRulesDir(t)
	emitted := auditActions(t, repoRoot(t))
	if len(emitted) < 20 {
		t.Fatalf("found only %d emitted actions; the extractor is broken and this "+
			"test would pass regardless", len(emitted))
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("cannot read %s, so nothing was checked: %v", dir, err)
	}
	// event.action: either a single scalar or a YAML list beneath it.
	single := regexp.MustCompile(`event\.action:\s*'?([a-z_.-]+)'?\s*$`)
	item := regexp.MustCompile(`^\s*-\s*'?([a-z_.-]+)'?\s*$`)

	// Values the decoder synthesises rather than passing through: these
	// are not audit actions and never will be.
	synthetic := map[string]bool{
		"blocked": true, "detected": true,
		"health-probe": true, "forwarding-test": true,
	}

	var dead []string
	checked := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			var names []string
			if m := single.FindStringSubmatch(l); m != nil {
				names = append(names, m[1])
			} else if strings.Contains(l, "event.action:") {
				// A list: take the indented items that follow.
				for _, nl := range lines[i+1:] {
					m := item.FindStringSubmatch(nl)
					if m == nil {
						break
					}
					names = append(names, m[1])
				}
			}
			for _, n := range names {
				if synthetic[n] {
					continue
				}
				checked++
				if !emitted[n] {
					dead = append(dead, e.Name()+": "+n)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no event.action values were read from the Sigma rules; the parser " +
			"is wrong and this test proves nothing")
	}
	if len(dead) > 0 {
		sort.Strings(dead)
		known := make([]string, 0, len(emitted))
		for a := range emitted {
			known = append(known, a)
		}
		sort.Strings(known)
		t.Errorf("these Sigma rules match actions this product never emits, so they "+
			"cannot fire:\n  %s\n\nemitted vocabulary: %s",
			strings.Join(dead, "\n  "), strings.Join(known, ", "))
	}
}

// Rule ids must be the ones the documented scheme generates, so a lost
// file can be regenerated and somebody else's content can be told from
// ours. The ids shipped before 20 December 2026 were UUIDv5 with the
// namespace and name unrecorded: reproducible by nobody, including us.
func TestSigmaRuleIDsFollowTheScheme(t *testing.T) {
	dir := sigmaRulesDir(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("cannot read %s: %v", dir, err)
	}
	legacy := regexp.MustCompile(`(\d{6}[a-z]?)`)
	idLine := regexp.MustCompile(`(?m)^id:\s*(\S+)`)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		lm := legacy.FindStringSubmatch(e.Name())
		if lm == nil {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		im := idLine.FindSubmatch(b)
		if im == nil {
			t.Errorf("%s has no id", e.Name())
			continue
		}
		want := resourceID("rule", strings.TrimSuffix(e.Name(), ".yml"))
		if string(im[1]) != want {
			t.Errorf("%s: id is %s, the scheme gives %s "+
				"(regenerate with scripts/sigma-rule-id.py --write)",
				e.Name(), im[1], want)
		}
	}
}

func sigmaRulesDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(repoRoot(t), "integrations", "wazuh", "rules")
	if _, err := os.Stat(d); err != nil {
		t.Skipf("no Sigma rules shipped: %v", err)
	}
	return d
}

// resourceID is scripts/sigma-rule-id.py in Go, so the test does not
// trust the script it is checking.
//
//	uuid5(NAMESPACE_DNS, "<type>/<name>/<version>")
//
// This is the MANAGER's convention, not ours, and it was verified
// against two resources a real 5.0 manager loaded from this package:
//
//	decoder/rpm-improved/0     -> dc866896-9a96-5bc1-9626-340661c44977
//	integration/rpm-improved/0 -> 2079be4d-52b2-5bf1-be43-055a261b324d
//
// Both reproduce exactly. The scheme it replaced was our own invention
// -- uuid5(uuid5(URL, repo), "<legacy numeric id>") -- which no manager
// could derive from a resource name, so nobody but us could check an id
// was ours.
func resourceID(kind, name string) string {
	// RFC 4122 namespace for DNS names.
	nsDNS := [16]byte{
		0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
		0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
	}
	return formatUUID(uuid5(nsDNS, kind+"/"+name+"/0"))
}

func uuid5(ns [16]byte, name string) [16]byte {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	out[6] = (out[6] & 0x0f) | 0x50 // version 5
	out[8] = (out[8] & 0x3f) | 0x80 // RFC 4122 variant
	return out
}

func formatUUID(u [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// repoRoot finds the tree root from the test's working directory.
func repoRoot(t *testing.T) string {
	t.Helper()
	d, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := os.Stat(filepath.Join(d, "integrations")); err == nil {
			return d
		}
		d = filepath.Dir(d)
	}
	t.Skip("cannot find the repository root from the test's working directory")
	return ""
}

// auditActions reads the action literal out of every audit call in the
// tree, rather than grepping for anything that looks like one: a loose
// pattern picks up file names and media types and makes callers pass by
// accident.
//
// Two shapes, because the code uses both: the literal passed straight to
// audit, and the one put in a variable first so a branch can pick it.
// The name may have no dot -- "apply" is an action.
func auditActions(t *testing.T, root string) map[string]bool {
	t.Helper()
	call := regexp.MustCompile(
		`(?s)(?:a\.audit|a\.auditSystem|auditSystem)\(.{0,200}?"([a-z_]+(?:\.[a-z_]+)?)"`)
	assign := regexp.MustCompile(`action\s*(?::?=)\s*"([a-z_]+(?:\.[a-z_]+)?)"`)
	out := map[string]bool{}
	for _, dir := range []string{"internal/api", "internal/service", "internal/store", "cmd"} {
		_ = filepath.Walk(filepath.Join(root, "core", dir),
			func(path string, _ os.FileInfo, err error) error {
				if err != nil || !strings.HasSuffix(path, ".go") {
					return nil
				}
				b, rerr := os.ReadFile(path)
				if rerr != nil {
					return nil
				}
				for _, m := range call.FindAllStringSubmatch(string(b), -1) {
					out[m[1]] = true
				}
				for _, m := range assign.FindAllStringSubmatch(string(b), -1) {
					out[m[1]] = true
				}
				return nil
			})
	}
	return out
}
