package service

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// DB-IP publishes a free country database in MaxMind's own MMDB format,
// under CC BY 4.0, with no account and no key.
//
// This is the default on a fresh installation, and the reason is not
// convenience. Country rules, the attack map and the per-country views
// are security features, and before this they did nothing at all until
// somebody went to MaxMind, accepted a licence agreement, created an
// account, generated a key and pasted it in. A security feature that is
// off until a stranger's signup form has been completed is, for most
// installations, a security feature that is off.
//
// The file is a plain gzipped .mmdb rather than MaxMind's tarball, and
// it carries country.iso_code at the same path, so nginx's geoip2
// module reads it with the configuration already rendered -- verified
// against the real file rather than assumed.
//
// It is smaller too: 8MB against GeoLite2-City's 50MB, and that weight
// travels to every proxy in every bundle.
//
// Attribution is a licence condition, not a courtesy. CC BY 4.0
// requires crediting DB-IP, so the panel states it wherever the source
// is shown, and removing the credit while still shipping the data would
// put the operator in breach.
const dbipAttribution = "IP geolocation by DB-IP (https://db-ip.com), " +
	"licensed under CC BY 4.0."

// dbipGeoIP fetches the current free country database.
//
// Files are published per month. The current month is tried first and
// the previous month is the fallback, because for the first days of a
// month the new file may not be up yet -- and a refresh that fails on
// the 1st would leave the installation with no country data at all
// rather than with data that is a few weeks old.
// dbipName is the file DB-IP publishes for a given month.
func dbipName(m time.Time) string {
	return "dbip-country-lite-" + m.Format("2006-01") + ".mmdb"
}

func dbipGeoIP(ctx context.Context) (body []byte, name string, err error) {
	now := time.Now().UTC()
	months := []time.Time{now, now.AddDate(0, -1, 0)}

	var lastErr error
	for _, m := range months {
		b, ferr := dbipFetch(ctx, "https://download.db-ip.com/free/"+dbipName(m)+".gz")
		if ferr == nil {
			return b, dbipName(m), nil
		}
		lastErr = ferr
	}
	return nil, "", lastErr
}

func dbipFetch(ctx context.Context, u string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	resp, derr := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if derr != nil {
		return nil, fmt.Errorf("could not reach DB-IP: %w", derr)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("DB-IP has not published %s yet", u[len("https://download.db-ip.com/free/"):])
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DB-IP answered %s", resp.Status)
	}

	gz, gerr := gzip.NewReader(io.LimitReader(resp.Body, 256<<20))
	if gerr != nil {
		return nil, fmt.Errorf("the download is not gzip: %w", gerr)
	}
	defer gz.Close()
	b, rerr := io.ReadAll(io.LimitReader(gz, 512<<20))
	if rerr != nil {
		return nil, fmt.Errorf("the database could not be read: %w", rerr)
	}
	// A truncated download that still gunzips would otherwise be stored
	// and handed to every proxy, where nginx would refuse to start.
	if len(b) < 1<<20 {
		return nil, fmt.Errorf("the database is only %d bytes, which is too small to be real", len(b))
	}
	return b, nil
}
