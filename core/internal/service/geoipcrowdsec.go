package service

import (
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/geoip"
	"os"
	"path/filepath"
	"time"
)

// crowdsecMMDBDir is where CrowdSec keeps the databases it maintains.
// Overridable because a package install and a container put it in
// different places.
func crowdsecMMDBDir() string {
	if d := os.Getenv("RPM_CROWDSEC_DATA_DIR"); d != "" {
		return d
	}
	return "/crowdsec-data"
}

// crowdsecGeoIP reads the country database CrowdSec already keeps.
//
// CrowdSec downloads it from its own infrastructure as part of the
// geoip-enrich parser, so on a host running CrowdSec the file is
// already there and already current — and asking the operator to
// create a MaxMind account to fetch a second copy of the same data is
// make-work.
//
// Nothing is redistributed: this reads a file the operator's own
// software put on the operator's own disk. The attribution MaxMind's
// licence asks for is shown in the panel wherever this data is used.
//
// City rather than Country because City is what CrowdSec keeps, and
// it carries the country fields geoip2 needs. It is also about seven
// times the size, which the panel says out loud, because that weight
// travels to every proxy in every bundle.
func crowdsecGeoIP() (body []byte, name string, modified time.Time, err error) {
	dir := crowdsecMMDBDir()
	// City first: it has the country fields. ASN alone does not.
	for _, candidate := range []string{"GeoLite2-City.mmdb", "GeoLite2-Country.mmdb"} {
		p := filepath.Join(dir, candidate)
		st, serr := os.Stat(p)
		if serr != nil {
			continue
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil, "", time.Time{}, fmt.Errorf(
				"found %s but could not read it: %w — the directory is mounted, "+
					"but not readable by this container", candidate, rerr)
		}
		if len(b) < 1024 {
			return nil, "", time.Time{}, fmt.Errorf(
				"%s is only %d bytes, which is not a database", candidate, len(b))
		}
		return b, candidate, st.ModTime(), nil
	}
	return nil, "", time.Time{}, fmt.Errorf(
		"no GeoLite2 database found in %s. CrowdSec keeps one once the "+
			"geoip-enrich parser has run; if CrowdSec is on another host, or its "+
			"data directory is not mounted here, use a MaxMind licence key instead",
		dir)
}

// CrowdSecGeoIPStatus is what the screen needs to offer the choice
// honestly: whether the file is there, how big, and — the part that
// actually matters — how old the DATA is.
//
// The two ages are not the same and the difference is not academic.
// On the installation this was written against, the file had been
// downloaded two days earlier and the database inside it was built
// ten months before that. Reporting the file's date would have
// claimed the data was fresh when it was not, which is the one thing
// a geolocation database must never do: a stale one does not fail,
// it answers confidently and wrongly.
type CrowdSecGeoIPStatus struct {
	Available bool   `json:"available"`
	Name      string `json:"name,omitempty"`
	Bytes     int    `json:"bytes,omitempty"`
	// When the file arrived on this host.
	Modified string `json:"modified,omitempty"`
	// When MaxMind built the data inside it. This is the real age.
	BuiltOn string `json:"built_on,omitempty"`
	AgeDays int    `json:"age_days,omitempty"`
	Stale   bool   `json:"stale"`
	Detail  string `json:"detail"`
}

// staleAfterDays is when a country database stops being trustworthy.
// Address blocks move between countries continuously; MaxMind rebuild
// GeoLite2 weekly, so anything past a couple of months is answering
// about an internet that has moved on.
const staleAfterDays = 60

func (s *Service) CrowdSecGeoIPStatus() CrowdSecGeoIPStatus {
	b, name, mod, err := crowdsecGeoIP()
	if err != nil {
		return CrowdSecGeoIPStatus{Detail: err.Error()}
	}
	out := CrowdSecGeoIPStatus{
		Available: true, Name: name, Bytes: len(b),
		Modified: mod.UTC().Format("2006-01-02"),
	}
	mb := len(b) / (1024 * 1024)

	meta, merr := geoip.Parse(b)
	if merr != nil || meta.BuildEpoch == 0 {
		out.Detail = fmt.Sprintf(
			"%s, %d MB, downloaded %s — but its build date could not be read, "+
				"so how current the data is cannot be told",
			name, mb, out.Modified)
		return out
	}
	built := time.Unix(meta.BuildEpoch, 0).UTC()
	out.BuiltOn = built.Format("2006-01-02")
	out.AgeDays = int(time.Since(built).Hours() / 24)
	out.Stale = out.AgeDays > staleAfterDays

	if out.Stale {
		out.Detail = fmt.Sprintf(
			"%s, %d MB. Downloaded %s, but the data inside was built %s — %s. "+
				"CrowdSec refreshes the file, not necessarily the data: a stale "+
				"country database does not fail, it answers wrongly. Your own "+
				"MaxMind key gets a current one.",
			name, mb, out.Modified, out.BuiltOn, humanAge(out.AgeDays))
		return out
	}
	out.Detail = fmt.Sprintf("%s, %d MB, data built %s (%s)",
		name, mb, out.BuiltOn, humanAge(out.AgeDays))
	return out
}

func humanAge(days int) string {
	switch {
	case days <= 0:
		return "today"
	case days == 1:
		return "yesterday"
	default:
		return fmt.Sprintf("%d days ago", days)
	}
}
