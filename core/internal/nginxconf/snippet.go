// Package nginxconf holds the checks that decide whether an operator's
// own configuration text is safe to render.
//
// Its own package because BOTH the save path and the validate-before-save
// endpoint must apply it. They used not to: validation lived behind a
// "check with nginx" button while the save path accepted anything, so a
// snippet that escaped its server block went in unexamined. A check only
// one caller performs is a check an attacker simply does not call.
package nginxconf

import (
	"fmt"
	"strings"
)

// CheckSnippet is the whole static verdict on a custom snippet. It does
// not need a node and never blocks, so there is no excuse for any write
// path to skip it.
func CheckSnippet(body string) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if err := guards(body); err != nil {
		return err
	}
	return checkBraces(body)
}

// snippetGuards refuses the handful of directives that would be valid nginx
// and a serious problem anyway.
func guards(body string) error {
	lower := strings.ToLower(body)
	for _, bad := range []struct{ tok, why string }{
		{"load_module",
			"load_module loads arbitrary native code into nginx and belongs in the image, not in a snippet"},
		{"include ",
			"include pulls in a file this system does not manage, so the running configuration would no longer match what is stored here"},
		{"perl_",
			"the perl module executes arbitrary code inside the worker"},
		{"js_import",
			"js_import loads JavaScript from disk; the modules this system ships are loaded for you"},
	} {
		for _, line := range strings.Split(lower, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, bad.tok) {
				return fmt.Errorf("%s is not allowed in a snippet: %s", strings.TrimSpace(bad.tok), bad.why)
			}
		}
	}
	return checkBraces(body)
}

// checkBraces refuses a snippet that leaves the block it was given.
//
// Counting braces and comparing totals is NOT enough, and the gap is a
// privilege escalation rather than a nicety. This body is balanced:
//
//	} server { listen 9999; location / { return 200 "pwned"; }
//
// One close, one open. It closes the server block the snippet sits in and
// starts a new one -- and because the result is still valid nginx, it
// passes `nginx -t` as well. Rendered and applied, it gave an arbitrary
// listener on an arbitrary port, answering before the WAF, the access
// list, CrowdSec or TLS ever ran. Proven in the lab, not theorised.
//
// The real rule is that the running depth must never go NEGATIVE: a
// snippet may open and close its own blocks, and may not close one it did
// not open.
func checkBraces(body string) error {
	depth, line := 0, 1
	var quote rune
	var prev rune
	inComment := false

	for _, r := range body {
		switch {
		case r == '\n':
			line++
			inComment = false
		case inComment:
			// nothing until end of line
		case quote != 0:
			// A brace inside a string is text. So is one after a
			// backslash, which is how a regex location writes a literal.
			if r == quote && prev != '\\' {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '#':
			inComment = true
		case r == '{':
			depth++
		case r == '}':
			depth--
			if depth < 0 {
				return fmt.Errorf(
					"line %d closes a block this snippet did not open. That would end the "+
						"server block it sits inside and let whatever follows become "+
						"configuration of its own -- a listener on any port, answering "+
						"before the WAF, the access list and TLS. A snippet may open and "+
						"close its own blocks and nothing else", line)
			}
		}
		prev = r
	}
	if quote != 0 {
		return fmt.Errorf("an unterminated %c quote: everything after it would be read as text", quote)
	}
	if depth > 0 {
		return fmt.Errorf(
			"this snippet leaves %d block(s) open, so the configuration after it would be "+
				"swallowed into them", depth)
	}
	return nil
}
