// Package npmimport reads an NginxProxyManager database dump and maps it
// onto RPM's own portable format.
//
// It parses INSERT statements rather than opening a database. NPM ships
// on SQLite and can be pointed at MySQL, and both produce INSERTs from
// one command -- `sqlite3 database.sqlite .dump` or `mysqldump`. Linking
// a SQL engine into a security product so a migration anyone runs once
// can read a file is a permanent increase in attack surface for a
// single-use convenience, and a dump needs neither credentials nor
// network reach into the old installation.
package npmimport

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// Row is one parsed INSERT, column name to value. A NULL is absent.
type Row map[string]string

// Parse reads every INSERT in a dump and groups the rows by table.
func Parse(dump string) (map[string][]Row, error) {
	out := map[string][]Row{}
	stmts := splitStatements(dump)
	// Column names per table, taken from CREATE TABLE.
	//
	// `sqlite3 database.sqlite .dump` -- the command anyone migrating
	// will actually run -- writes INSERT INTO t VALUES(...) with no
	// column list at all. Requiring one skipped every row in the most
	// common input while quietly succeeding on the rest, so a plan came
	// back with the access lists and none of the hosts.
	schema := map[string][]string{}
	for _, stmt := range stmts {
		if t, cols, ok := parseCreate(stmt); ok {
			schema[t] = cols
		}
	}
	for _, stmt := range stmts {
		t, cols, vals, ok := parseInsert(stmt, schema)
		if !ok {
			continue
		}
		for _, tuple := range vals {
			r := Row{}
			for i, c := range cols {
				if i < len(tuple) && tuple[i] != nil {
					r[c] = *tuple[i]
				}
			}
			out[t] = append(out[t], r)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no INSERT statements found; is this a database dump?")
	}
	return out, nil
}

// splitStatements breaks on semicolons that are not inside a string.
// A naive split tears apart any value containing one, and NPM's
// advanced_config column routinely holds nginx directives.
func splitStatements(s string) []string {
	var out []string
	var b strings.Builder
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			if inStr && i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
				i++
				continue
			}
			inStr = !inStr
		}
		if c == ';' && !inStr {
			out = append(out, b.String())
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	if strings.TrimSpace(b.String()) != "" {
		out = append(out, b.String())
	}
	return out
}

// parseCreate reads the column names out of a CREATE TABLE, in order.
func parseCreate(stmt string) (string, []string, bool) {
	s := strings.TrimSpace(stmt)
	up := strings.ToUpper(s)
	if !strings.HasPrefix(up, "CREATE TABLE") {
		return "", nil, false
	}
	s = strings.TrimSpace(s[len("CREATE TABLE"):])
	if strings.HasPrefix(strings.ToUpper(s), "IF NOT EXISTS") {
		s = strings.TrimSpace(s[len("IF NOT EXISTS"):])
	}
	table, rest := readIdent(s)
	if table == "" {
		return "", nil, false
	}
	body, _, ok := readParens(strings.TrimSpace(rest))
	if !ok {
		return "", nil, false
	}
	var cols []string
	for _, part := range splitTop(body) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// Table-level constraints are not columns.
		switch strings.ToUpper(strings.Fields(part)[0]) {
		case "PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT", "KEY", "INDEX":
			continue
		}
		name, _ := readIdent(part)
		if name != "" {
			cols = append(cols, name)
		}
	}
	return table, cols, len(cols) > 0
}

func parseInsert(stmt string, schema map[string][]string) (table string, cols []string, vals [][]*string, ok bool) {
	s := strings.TrimSpace(stmt)
	if !strings.HasPrefix(strings.ToUpper(s), "INSERT INTO") {
		return "", nil, nil, false
	}
	s = strings.TrimSpace(s[len("INSERT INTO"):])
	table, s = readIdent(s)
	if table == "" {
		return "", nil, nil, false
	}
	s = strings.TrimSpace(s)
	var rest string
	if strings.HasPrefix(s, "(") {
		list, r, okp := readParens(s)
		if !okp {
			return "", nil, nil, false
		}
		for _, c := range splitTop(list) {
			cols = append(cols, strings.Trim(strings.TrimSpace(c), "`\"[]"))
		}
		rest = r
	} else {
		// No column list: fall back to the order CREATE TABLE declared.
		cols = schema[table]
		if len(cols) == 0 {
			return "", nil, nil, false
		}
		rest = s
	}
	rest = strings.TrimSpace(rest)
	if !strings.HasPrefix(strings.ToUpper(rest), "VALUES") {
		return "", nil, nil, false
	}
	rest = strings.TrimSpace(rest[len("VALUES"):])
	for {
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "(") {
			break
		}
		tupleStr, r2, okt := readParens(rest)
		if !okt {
			break
		}
		var tuple []*string
		for _, v := range splitTop(tupleStr) {
			tuple = append(tuple, sqlValue(strings.TrimSpace(v)))
		}
		vals = append(vals, tuple)
		rest = strings.TrimSpace(r2)
		if strings.HasPrefix(rest, ",") {
			rest = rest[1:]
			continue
		}
		break
	}
	return table, cols, vals, len(cols) > 0 && len(vals) > 0
}

func readIdent(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", s
	}
	switch s[0] {
	case '`', '"', '[':
		q := s[0]
		if q == '[' {
			q = ']'
		}
		end := strings.IndexByte(s[1:], q)
		if end < 0 {
			return "", s
		}
		return s[1 : 1+end], s[2+end:]
	}
	i := 0
	for i < len(s) && (s[i] == '_' || s[i] == '.' ||
		unicode.IsLetter(rune(s[i])) || unicode.IsDigit(rune(s[i]))) {
		i++
	}
	name := s[:i]
	if d := strings.LastIndex(name, "."); d >= 0 {
		name = name[d+1:]
	}
	return name, s[i:]
}

func readParens(s string) (string, string, bool) {
	if !strings.HasPrefix(s, "(") {
		return "", s, false
	}
	depth, inStr := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			if inStr && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[1:i], s[i+1:], true
			}
		}
	}
	return "", s, false
}

func splitTop(s string) []string {
	var out []string
	var b strings.Builder
	depth, inStr := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' {
			if inStr && i+1 < len(s) && s[i+1] == '\'' {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
				i++
				continue
			}
			inStr = !inStr
		}
		if !inStr {
			if c == '(' {
				depth++
			}
			if c == ')' {
				depth--
			}
			if c == ',' && depth == 0 {
				out = append(out, b.String())
				b.Reset()
				continue
			}
		}
		b.WriteByte(c)
	}
	out = append(out, b.String())
	return out
}

func sqlValue(v string) *string {
	if strings.EqualFold(v, "NULL") {
		return nil
	}
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		inner := v[1 : len(v)-1]
		inner = strings.ReplaceAll(inner, "''", "'")
		// MySQL escapes with backslashes; SQLite does not.
		inner = strings.ReplaceAll(inner, `\'`, `'`)
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\n`, "\n")
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return &inner
	}
	if len(v) > 1 && (v[0] == 'X' || v[0] == 'x') && strings.HasPrefix(v[1:], "'") {
		return nil
	}
	s := strings.TrimSpace(v)
	return &s
}

func (r Row) str(k string) string { return r[k] }

func (r Row) num(k string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(r[k]))
	return n
}

// boolish reads NPM's mix of 1/0, true/false and "on".
func (r Row) boolish(k string) bool {
	switch strings.ToLower(strings.TrimSpace(r[k])) {
	case "1", "true", "t", "on", "yes":
		return true
	}
	return false
}
