package siem

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// What the collector agent on this host is actually doing with the feed.
//
// Everything else on the SIEM screen describes our half: we write a
// file, and we can say whether we are writing it. That half was never
// the one that broke. Four days of this integration were spent on
// questions only the agent could answer -- is it running, has it found
// the file, is it connected, is anything being dropped -- and they were
// answered each time by somebody with a shell on the host reading two
// state files.
//
// So we read the same two files and put the answer on the screen. The
// agent writes them itself, every few seconds, with no API and no
// credentials involved.
//
// It is READ-ONLY and optional. Mount the agent's run directory into
// this container and the panel fills in; leave it out and the panel
// says it cannot see, which is honest and is not an error:
//
//	volumes:
//	  - /var/ossec/var/run:/host/wazuh:ro
type AgentStatus struct {
	// Visible is false when the state directory is not mounted. The
	// screen then explains how to mount it rather than implying the
	// agent is broken.
	Visible bool   `json:"visible"`
	Why     string `json:"why,omitempty"`

	Connected       bool   `json:"connected"`
	Status          string `json:"status,omitempty"`
	LastKeepaliveAt string `json:"last_keepalive_at,omitempty"`
	Sent            int64  `json:"sent"`
	Failed          int64  `json:"failed"`

	// About OUR file specifically, not the agent's other logs.
	Reading   bool   `json:"reading"`
	Location  string `json:"location,omitempty"`
	Events    int64  `json:"events"`
	Bytes     int64  `json:"bytes"`
	Drops     int64  `json:"drops"`
	WindowEnd string `json:"window_end,omitempty"`

	// HostPath is the feed's path as the HOST sees it, which is the
	// path the agent has to be given and is not the path above.
	//
	// Empty when it cannot be derived, which the screen reports rather
	// than filling in with a guess.
	HostPath string `json:"host_path,omitempty"`
}

// FeedHostPath translates a path inside this container to the path the
// host sees, by reading this process's own mount table.
//
// The agent runs on the host and cannot see /var/log/rpm/events.json at
// all; it has to be told the volume underneath. The two look
// interchangeable, the agent reports success either way, and the feed
// stays empty -- the single most expensive confusion in this
// integration.
//
// Derived rather than assumed, because the assumption is wrong on
// anything but Docker. The panel used to build this path from a
// hardcoded /var/lib/docker/volumes/..., which under Podman names a
// directory that does not exist, and hands the operator a config the
// agent accepts and silently does nothing with. mountinfo's root field
// is whatever the runtime actually used, so this is correct on both and
// needs no detection of which one is in play.
//
// /proc/self/mountinfo, per mount:
//
//	ID parent major:minor ROOT MOUNTPOINT options... - fstype source
//	                      ^^^^ ^^^^^^^^^^
//
// The longest mount point that contains the file wins, because mounts
// nest and the nearest one is the one that carries it.
func FeedHostPath(feed string) string {
	return feedHostPathFrom("/proc/self/mountinfo", feed)
}

func feedHostPathFrom(mountinfo, feed string) string {
	feed = strings.TrimSpace(feed)
	if !strings.HasPrefix(feed, "/") {
		return ""
	}
	b, err := os.ReadFile(mountinfo)
	if err != nil {
		return ""
	}
	bestRoot, bestPoint := "", ""
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		root, point := f[3], f[4]
		// Octal escapes: the kernel writes \040 for a space and so on.
		root, point = unescapeMount(root), unescapeMount(point)
		if point != "/" && !strings.HasPrefix(feed, strings.TrimSuffix(point, "/")+"/") {
			continue
		}
		if len(point) >= len(bestPoint) {
			bestRoot, bestPoint = root, point
		}
	}
	if bestPoint == "" || bestRoot == "" {
		return ""
	}
	rel := strings.TrimPrefix(feed, strings.TrimSuffix(bestPoint, "/"))
	return strings.TrimSuffix(bestRoot, "/") + rel
}

// unescapeMount undoes the kernel's octal escaping in mountinfo.
func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			var v int
			ok := true
			for _, c := range s[i+1 : i+4] {
				if c < '0' || c > '7' {
					ok = false
					break
				}
				v = v*8 + int(c-'0')
			}
			if ok {
				out.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// stateDir is where the agent's run directory is mounted. Overridable
// because not every deployment can mount at the same place.
func stateDir() string {
	if d := os.Getenv("RPM_WAZUH_STATE_DIR"); d != "" {
		return d
	}
	return "/host/wazuh"
}

// AgentState reports what the local collector agent is doing with the
// feed file. feedPath is the path RPM writes, as RPM sees it; the agent
// sees the same file under the host's own path, so the two are matched
// on base name rather than on the full path -- a container writing
// /var/log/rpm/events.json and an agent reading
// /var/lib/docker/volumes/rpm_events/_data/events.json are the same
// file, and comparing full paths would always say no.
func AgentState(feedPath string) AgentStatus {
	// Resolved before the mount check, and reported either way. An
	// operator whose state directory is NOT mounted is precisely the
	// one who still needs to be told the host path, because they are
	// the one who has not finished the setup.
	hostPath := FeedHostPath(feedPath)

	dir := stateDir()
	if _, err := os.Stat(dir); err != nil {
		return AgentStatus{
			Visible: false,
			Why: "the agent's run directory is not mounted into this container, " +
				"so this panel cannot see what the agent is doing",
			HostPath: hostPath,
		}
	}
	out := AgentStatus{Visible: true, HostPath: hostPath}

	// wazuh-agentd.state: key='value' lines.
	if b, err := os.ReadFile(filepath.Join(dir, "wazuh-agentd.state")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, "'\"")
			switch k {
			case "status":
				out.Status = v
				out.Connected = v == "connected"
			case "last_keepalive":
				out.LastKeepaliveAt = v
			case "msg_count":
				out.Sent, _ = strconv.ParseInt(v, 10, 64)
			case "failed":
				out.Failed, _ = strconv.ParseInt(v, 10, 64)
			}
		}
	}

	// wazuh-logcollector.state: JSON, one entry per file it watches.
	if b, err := os.ReadFile(filepath.Join(dir, "wazuh-logcollector.state")); err == nil {
		var doc struct {
			Global struct {
				End   string `json:"end"`
				Files []struct {
					Location string `json:"location"`
					Events   int64  `json:"events"`
					Bytes    int64  `json:"bytes"`
					Targets  []struct {
						Name  string `json:"name"`
						Drops int64  `json:"drops"`
					} `json:"targets"`
				} `json:"files"`
			} `json:"global"`
		}
		if json.Unmarshal(b, &doc) == nil {
			want := filepath.Base(feedPath)
			out.WindowEnd = doc.Global.End
			for _, f := range doc.Global.Files {
				if want == "" || filepath.Base(f.Location) != want {
					continue
				}
				out.Reading = true
				out.Location = f.Location
				out.Events = f.Events
				out.Bytes = f.Bytes
				for _, t := range f.Targets {
					out.Drops += t.Drops
				}
				break
			}
		}
	}
	return out
}

// Stale reports whether the agent has stopped checking in. The state
// files are written by a running agent, so a file that stopped moving
// is an agent that stopped: the numbers in it stay plausible for ever
// and would otherwise read as a healthy agent.
func (a AgentStatus) Stale() bool {
	if !a.Visible || a.LastKeepaliveAt == "" {
		return false
	}
	for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, a.LastKeepaliveAt); err == nil {
			return time.Since(t) > 10*time.Minute
		}
	}
	return false
}
