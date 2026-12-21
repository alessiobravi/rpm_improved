package siem

import (
	"os"
	"path/filepath"
	"testing"
)

// The mount table as Docker and Podman actually write it. The point of
// the test is that one function is right on both without being told
// which it is looking at.
func TestFeedHostPathAcrossRuntimes(t *testing.T) {
	const docker = `421 403 254:0 /var/lib/docker/volumes/rpm_events/_data /var/log/rpm rw,relatime master:1 - ext4 /dev/mapper/vg-root rw
403 402 254:0 /var/lib/docker/overlay2/abc/diff / rw,relatime - ext4 /dev/mapper/vg-root rw
`
	const podman = `512 499 253:1 /var/lib/containers/storage/volumes/rpm_events/_data /var/log/rpm rw,relatime - xfs /dev/vda1 rw
499 498 253:1 /var/lib/containers/storage/overlay/xyz/diff / rw,relatime - xfs /dev/vda1 rw
`
	// A bind mount of a host directory, which many operators prefer.
	const bind = `300 299 254:0 /srv/rpm-logs /var/log/rpm rw,relatime - ext4 /dev/sda1 rw
299 298 254:0 /var/lib/docker/overlay2/q/diff / rw,relatime - ext4 /dev/sda1 rw
`
	// A space in the path: the kernel escapes it as \040.
	const spaced = `300 299 254:0 /srv/rpm\040logs /var/log/rpm rw,relatime - ext4 /dev/sda1 rw
299 298 254:0 / / rw,relatime - ext4 /dev/sda1 rw
`
	cases := []struct {
		name, table, feed, want string
	}{
		{"docker named volume", docker, "/var/log/rpm/events.json",
			"/var/lib/docker/volumes/rpm_events/_data/events.json"},
		{"podman named volume", podman, "/var/log/rpm/events.json",
			"/var/lib/containers/storage/volumes/rpm_events/_data/events.json"},
		{"host bind mount", bind, "/var/log/rpm/events.json", "/srv/rpm-logs/events.json"},
		{"escaped space", spaced, "/var/log/rpm/events.json", "/srv/rpm logs/events.json"},
		// Not under any mount but the root: the root's own mapping applies.
		{"root only", "1 0 254:0 / / rw - ext4 /dev/sda1 rw\n", "/tmp/x.json", "/tmp/x.json"},
		{"relative feed is refused", docker, "events.json", ""},
		{"empty feed is refused", docker, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "mountinfo")
			if err := os.WriteFile(f, []byte(c.table), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := feedHostPathFrom(f, c.feed); got != c.want {
				t.Fatalf("feed %q:\n got %q\nwant %q", c.feed, got, c.want)
			}
		})
	}
}

// A missing mount table must yield "" rather than a guess, because the
// screen shows a guess to an operator as though it were a fact.
func TestFeedHostPathWithNoMountTable(t *testing.T) {
	if got := feedHostPathFrom(filepath.Join(t.TempDir(), "nope"), "/var/log/rpm/events.json"); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}
