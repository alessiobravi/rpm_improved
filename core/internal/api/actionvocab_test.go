package api

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Where an action name is compared rather than emitted.
//
// The Wazuh rule that matched exception.create was not a typo, it was a
// name with no referent -- and it was not the only one. kindOf in the
// store switched on profile.attach, host.protection and
// exception.create, none of which has ever been emitted, so the host
// timeline coloured every protection change as plain "config" and
// looked correct, because the default branch is a real answer.
//
// Checking the shipped rules closed one instance. The hazard is the
// class: anywhere a literal is compared against an action, the compiler
// sees two strings and the reader sees a contract.
//
// Files that legitimately define rather than compare are excluded by
// name below, with the reason.
func TestActionNamesComparedInCodeAreReal(t *testing.T) {
	root := repoRoot(t)
	emitted := auditActions(t, root)
	if len(emitted) < 20 {
		t.Fatalf("found only %d emitted actions; the extractor is broken and this test "+
			"would pass regardless", len(emitted))
	}

	// A case clause, with EVERY literal in it, or an == comparison.
	//
	// Matching only the literal straight after "case" checked the first
	// name in the list and silently ignored the rest -- so a clause
	// listing four actions was a quarter tested, and the test reported
	// success for the three it never looked at. Found by reintroducing a
	// defect with three dead names and seeing one come back.
	clause := regexp.MustCompile(`(?s)\bcase\s+("(?:[^"]*"(?:\s*,\s*)?)+)\s*:`)
	eq := regexp.MustCompile(`==\s*"([a-z_]+\.[a-z_]+)"`)
	lit := regexp.MustCompile(`"([a-z_]+\.[a-z_]+)"`)

	type hit struct {
		file, action string
		line         int
	}
	var dead []hit
	for _, dir := range []string{"internal/api", "internal/service", "internal/store"} {
		_ = filepath.Walk(filepath.Join(root, "core", dir),
			func(path string, _ os.FileInfo, err error) error {
				if err != nil || !strings.HasSuffix(path, ".go") ||
					strings.HasSuffix(path, "_test.go") {
					return nil
				}
				b, rerr := os.ReadFile(path)
				if rerr != nil {
					return nil
				}
				src := string(b)
				type found struct {
					name string
					at   int
				}
				var names []found
				for _, m := range clause.FindAllStringSubmatchIndex(src, -1) {
					for _, l := range lit.FindAllStringSubmatchIndex(src[m[2]:m[3]], -1) {
						names = append(names, found{
							name: src[m[2]:m[3]][l[2]:l[3]],
							at:   m[2] + l[0],
						})
					}
				}
				for _, m := range eq.FindAllStringSubmatchIndex(src, -1) {
					names = append(names, found{name: src[m[2]:m[3]], at: m[0]})
				}
				for _, f := range names {
					name := f.name
					// Only names shaped like our audit vocabulary: a
					// noun, a dot, a verb. Other dotted literals in the
					// tree are hosts, files and media types.
					if !looksLikeAnAction(name, emitted) {
						continue
					}
					if emitted[name] {
						continue
					}
					dead = append(dead, hit{
						file:   strings.TrimPrefix(path, root+"/"),
						action: name,
						line:   1 + strings.Count(src[:f.at], "\n"),
					})
				}
				return nil
			})
	}
	if len(dead) > 0 {
		sort.Slice(dead, func(i, j int) bool { return dead[i].file < dead[j].file })
		var b strings.Builder
		for _, d := range dead {
			b.WriteString("\n  " + d.file + ":" + strconv.Itoa(d.line) + "  " + d.action)
		}
		t.Errorf(`these compare against an action name the product never emits, so the `+
			`branch is unreachable and the default answers instead -- silently, because `+
			`a default is a real answer:%s

Either the name is wrong, or the action was renamed and this was missed.
The emitted vocabulary is read from the audit call sites.`, b.String())
	}
}

// looksLikeAnAction keeps the check to our own vocabulary: the prefix
// must be one some real action uses. Without this the test reports
// media types, file names and host names as dead actions and gets
// switched off.
func looksLikeAnAction(name string, emitted map[string]bool) bool {
	prefix := name[:strings.Index(name, ".")]
	for e := range emitted {
		if strings.HasPrefix(e, prefix+".") {
			return true
		}
	}
	return false
}
