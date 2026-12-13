package notify

import "testing"

func TestHdrStripsLineBreaks(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a@b.com", "a@b.com"},
		{"a@b.com\r\nBcc: x@y.com", "a@b.comBcc: x@y.com"},
		{"a@b.com\nBcc: x@y.com", "a@b.comBcc: x@y.com"},
		{"a@b.com\r", "a@b.com"},
	} {
		if got := hdr(c.in); got != c.want {
			t.Errorf("hdr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
