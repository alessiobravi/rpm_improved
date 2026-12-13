package notify

import "testing"

func TestDotStuff(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain", "a\r\nb", "a\r\nb"},
		{"one dot line", "a\r\n.\r\nb", "a\r\n..\r\nb"},
		// The case the old ReplaceAll missed: non-overlapping matches
		// left the second bare, ending DATA early.
		{"two dot lines", "a\r\n.\r\n.\r\nb", "a\r\n..\r\n..\r\nb"},
		{"three dot lines", "a\r\n.\r\n.\r\n.\r\nb", "a\r\n..\r\n..\r\n..\r\nb"},
		{"leading dot", "a\r\n.hidden\r\nb", "a\r\n..hidden\r\nb"},
		{"dot first line", ".\r\na", "..\r\na"},
	} {
		if got := dotStuff(c.in); got != c.want {
			t.Errorf("%s: dotStuff(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// No line in the result may be a lone dot, which is what ends DATA.
func TestDotStuffLeavesNoTerminator(t *testing.T) {
	for _, in := range []string{
		"a\r\n.\r\n.\r\nb", ".\r\n.\r\n.\r\n", "x\r\n.\r\n", "\r\n.\r\n.\r\n",
	} {
		for _, l := range splitLines(dotStuff(in)) {
			if l == "." {
				t.Errorf("dotStuff(%q) still contains a bare dot line", in)
			}
		}
	}
}

func splitLines(s string) []string {
	out, cur := []string{}, ""
	for i := 0; i < len(s); i++ {
		if i+1 < len(s) && s[i] == '\r' && s[i+1] == '\n' {
			out = append(out, cur)
			cur = ""
			i++
			continue
		}
		cur += string(s[i])
	}
	return append(out, cur)
}
