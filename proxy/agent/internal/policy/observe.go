// Package policy reads the WAF policy actually present on this node.
//
// Everything else here reports intent: what the control plane sent. This
// reads the file open-appsec is really using and says what it contains. The
// two differing is the most useful signal in the system, because a policy
// that is configured and not in force fails silently -- the site serves, the
// panel looks right, and nothing blocks.
package policy

import (
	"os"
	"regexp"
	"strings"
)

// Observed maps a domain to the mode in force for it, plus the default that
// covers anything not named.
type Observed struct {
	Default string
	ByHost  map[string]string
}

var (
	reDefaultMode = regexp.MustCompile(`(?m)^\s{4}mode:\s*(\S+)`)
	reRuleHost    = regexp.MustCompile(`^\s*-\s*host:\s*"?([^"\s]+)"?`)
	reRuleMode    = regexp.MustCompile(`^\s*mode:\s*(\S+)`)
)

// Read parses the live policy. Deliberately a small line scan rather than a
// YAML dependency: the agent is the component that must never fail to start,
// and this only has to recognise shapes we write ourselves.
//
// An unreadable or unexpected file yields an empty result, never an error.
// "I could not tell" and "it is inactive" must not look the same.
func Read(path string) Observed {
	b, err := os.ReadFile(path)
	if err != nil {
		return Observed{}
	}
	out := Observed{ByHost: map[string]string{}}
	text := string(b)

	if m := reDefaultMode.FindStringSubmatch(text); len(m) == 2 {
		out.Default = m[1]
	}

	inRules := false
	var host string
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "specific-rules:") {
			inRules = true
			continue
		}
		// A key at column zero ends the block.
		if inRules && trimmed != "" && !strings.HasPrefix(line, " ") {
			inRules = false
		}
		if !inRules {
			continue
		}
		if m := reRuleHost.FindStringSubmatch(line); len(m) == 2 {
			host = m[1]
			continue
		}
		if host != "" {
			if m := reRuleMode.FindStringSubmatch(line); len(m) == 2 {
				out.ByHost[host] = m[1]
				host = ""
			}
		}
	}
	if len(out.ByHost) == 0 {
		out.ByHost = nil
	}
	return out
}

// ModeFor returns the mode in force for a domain: its own rule if it has one,
// otherwise the default.
func (o Observed) ModeFor(domain string) string {
	if m, ok := o.ByHost[domain]; ok {
		return m
	}
	return o.Default
}
