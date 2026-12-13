package update

import "testing"

func TestParse(t *testing.T) {
	for _, c := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"0.4.1", "0.4.1", true},
		{"v0.4.1", "0.4.1", true},
		{" v1.2.3 ", "1.2.3", true},
		{"0.5.0-rc1", "0.5.0-rc1", true},
		{"dev", "", false},
		{"", "", false},
		{"1.2.3.4", "", false},
		{"1.x.3", "", false},
		{"-1.0.0", "", false},
	} {
		got := Parse(c.in)
		if got.OK != c.ok || got.String() != c.want {
			t.Errorf("Parse(%q) = %q ok=%v, want %q ok=%v", c.in, got.String(), got.OK, c.want, c.ok)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.4.1", "0.4.2", true},
		{"0.4.1", "0.4.1", false},
		{"0.4.2", "0.4.1", false},
		// The reason this is not a string compare.
		{"0.9.0", "0.10.0", true},
		{"0.10.0", "0.9.0", false},
		{"1.0.0", "0.99.99", false},
		// A build with no version is never told it is behind.
		{"dev", "9.9.9", false},
		{"0.4.1", "garbage", false},
		// Prereleases.
		{"0.5.0-rc1", "0.5.0", true},
		{"0.5.0", "0.5.0-rc1", false},
		{"0.5.0-rc1", "0.5.0-rc2", true},
	} {
		if got := Newer(Parse(c.a), Parse(c.b)); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
