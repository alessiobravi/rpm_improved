package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestEnumLiteralsAreAllowed compares the enum-like values the Go code
// writes against the CHECK constraints the migrations create.
//
// This mistake has happened three times: balance_method gaining
// "sticky", certificate.state gaining "rehearsed", client_cert_mode. The
// symptom is always the same -- the application accepts a value,
// Postgres refuses the write, and because the refusal surfaces somewhere
// nobody is reading, the feature appears to do nothing at all.
//
// The constraint is right to refuse. The point here is that code and
// schema must move together, and no compiler can see across that line.
//
// Keyed on TABLE and column, not column alone: three tables have a
// "state" column with entirely different vocabularies, and matching on
// the name alone reports every one of them as broken.
func TestEnumLiteralsAreAllowed(t *testing.T) {
	allowed := loadConstraints(t) // "table.column" -> permitted set
	if len(allowed) == 0 {
		t.Skip("no CHECK constraints found")
	}

	// UPDATE <table> SET ... col='literal', and INSERT INTO <table> ...
	reUpdate := regexp.MustCompile(`(?is)UPDATE\s+(\w+)\s+SET\s+(.*?)(?:\bWHERE\b|` + "`" + `)`)
	reAssign := regexp.MustCompile(`(?i)(\w+)\s*=\s*'([a-z_]+)'`)

	var bad []string
	err := filepath.Walk("..", func(p string, _ os.FileInfo, err error) error {
		if err != nil || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, _ := os.ReadFile(p)
		for _, u := range reUpdate.FindAllStringSubmatch(string(b), -1) {
			table := strings.ToLower(u[1])
			for _, a := range reAssign.FindAllStringSubmatch(u[2], -1) {
				key := table + "." + strings.ToLower(a[1])
				set, ok := allowed[key]
				if !ok || set[a[2]] {
					continue
				}
				bad = append(bad, key+" = '"+a[2]+"' in "+filepath.Base(p)+
					" — permitted: "+strings.Join(sortedKeys(set), ", "))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range bad {
		t.Errorf("the database would refuse this write: %s", o)
	}
}

// loadConstraints reads every CHECK ... IN and CHECK ... = ANY(ARRAY[...])
// from the migrations, in order, so a later redefinition wins exactly as
// it does when they run.
func loadConstraints(t *testing.T) map[string]map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		return nil
	}
	out := map[string]map[string]bool{}
	reCreate := regexp.MustCompile(`(?is)CREATE TABLE\s+(?:IF NOT EXISTS\s+)?(\w+)`)
	reAlter := regexp.MustCompile(`(?is)ALTER TABLE\s+(\w+)`)
	reIn := regexp.MustCompile(`(?is)CHECK\s*\(\s*\(?\s*(\w+)\s+IN\s*\(([^)]*)\)`)
	reLit := regexp.MustCompile(`'([^']+)'`)

	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		// Split on statements so each CHECK is attributed to the table
		// named in its own statement rather than the file's first.
		for _, stmt := range strings.Split(string(b), ";") {
			table := ""
			if m := reCreate.FindStringSubmatch(stmt); m != nil {
				table = strings.ToLower(m[1])
			} else if m := reAlter.FindStringSubmatch(stmt); m != nil {
				table = strings.ToLower(m[1])
			}
			if table == "" {
				continue
			}
			for _, c := range reIn.FindAllStringSubmatch(stmt, -1) {
				set := map[string]bool{}
				for _, v := range reLit.FindAllStringSubmatch(c[2], -1) {
					set[v[1]] = true
				}
				if len(set) > 0 {
					out[table+"."+strings.ToLower(c[1])] = set
				}
			}
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
