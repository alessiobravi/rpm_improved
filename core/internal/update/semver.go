// Package update asks the public repository whether a newer release
// exists, and keeps the answer for the panel to show.
//
// It is the one place this product talks to a server that is not the
// operator's. That is worth stating plainly: the check is a single
// unauthenticated GET to the GitHub API, it sends no identifying
// information beyond what any HTTP request carries, and setting
// RPM_UPDATE_CHECK=false turns it off completely. Nothing about the
// fleet, the hosts or the traffic leaves the machine.
package update

import (
	"strconv"
	"strings"
)

// Ver is a release version, compared piece by piece rather than as a
// string: "0.10.0" is newer than "0.9.0", and a string compare says
// the opposite.
type Ver struct {
	Major, Minor, Patch int
	Pre                 string // "rc1" in 0.5.0-rc1; empty for a final release
	OK                  bool   // false when the text was not a version at all
}

// Parse reads "v0.4.1", "0.4.1" or "0.5.0-rc1". Anything else -- "dev"
// most of all, which is what a build made without the ldflag reports
// -- comes back with OK false, and the caller then offers no upgrade:
// a build whose version is unknown cannot be said to be behind.
func Parse(s string) Ver {
	v := Ver{}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return v
	}
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		v.Pre = s[i+1:]
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return Ver{}
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Ver{}
		}
		out[i] = n
	}
	v.Major, v.Minor, v.Patch, v.OK = out[0], out[1], out[2], true
	return v
}

// Newer reports whether b is a later release than a.
//
// A prerelease sorts before the final release of the same numbers, so
// 0.5.0-rc1 is older than 0.5.0 and neither is offered to someone
// already on 0.5.0.
func Newer(a, b Ver) bool {
	if !a.OK || !b.OK {
		return false
	}
	for _, p := range [][2]int{{b.Major, a.Major}, {b.Minor, a.Minor}, {b.Patch, a.Patch}} {
		if p[0] != p[1] {
			return p[0] > p[1]
		}
	}
	switch {
	case a.Pre == "" && b.Pre == "":
		return false
	case a.Pre != "" && b.Pre == "":
		return true // a is a prerelease of the same version; b is final
	case a.Pre == "" && b.Pre != "":
		return false
	default:
		return b.Pre > a.Pre
	}
}

func (v Ver) String() string {
	if !v.OK {
		return ""
	}
	s := strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) + "." + strconv.Itoa(v.Patch)
	if v.Pre != "" {
		s += "-" + v.Pre
	}
	return s
}
