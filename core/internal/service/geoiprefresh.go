package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RefreshGeoIP downloads from whichever feed this installation uses.
//
// Nothing about any of these databases is redistributed by this
// project — which is the whole reason they are fetched at run time
// rather than shipped in an image.
func (s *Service) RefreshGeoIP(ctx context.Context, tenant int64) error {
	prov, err := s.Store.GeoIPProvider(ctx, tenant)
	if err != nil {
		prov = "dbip"
	}
	return s.RefreshGeoIPFrom(ctx, tenant, prov, false)
}

// RefreshGeoIPFrom downloads from ONE named feed, whether or not it is
// the one this installation uses.
//
// Fetching and choosing are separate acts. An operator comparing feeds
// wants to pull a copy and look at it — its size, its build date, what
// it says about an address they know — before handing the whole
// installation over to it. Tying the two together meant the only way
// to see what a feed held was to adopt it first, and the only way back
// was to adopt the old one again and re-download.
// force is the operator pressing Fetch on a row: download whatever is
// there, now. Without it -- adopting a feed, or the weekly schedule --
// a copy from the same feed that is less than a day old is reused
// rather than fetched again. MaxMind rate-limits downloads per licence
// key, and switching feeds back and forth to compare them should not
// spend that budget on a file already on disk.
func (s *Service) RefreshGeoIPFrom(ctx context.Context, tenant int64, provider string, force bool) (err error) {
	defer func() {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		s.Store.GeoIPRefreshResult(ctx, tenant, err == nil, msg)
	}()

	// Already holding a recent copy from this very feed.
	if !force {
		fresh, ferr := s.Store.GeoIPFreshFrom(ctx, tenant, provider, 24*time.Hour)
		if ferr != nil {
			// Said, not swallowed: a broken check here would quietly
			// become "download every time", which is what it exists
			// to prevent and would show up only as a rate limit.
			s.logf("geoip: checking whether the stored copy is recent failed: %v", ferr)
		} else if fresh {
			return nil
		}
	}

	// The copy CrowdSec already keeps, when that is what was chosen.
	// Nothing is downloaded and no credential is needed: the file is
	// already on this host, put there by the operator's own CrowdSec.
	if provider == "crowdsec" {
		body, name, mod, cerr := crowdsecGeoIP()
		if cerr != nil {
			return cerr
		}
		return s.Store.SaveGeoIPFrom(ctx, tenant,
			fmt.Sprintf("%s via CrowdSec, dated %s", name, mod.UTC().Format("2006-01-02")),
			body, "crowdsec")
	}

	// DB-IP's free country database: no account, no key, MaxMind's own
	// format. The default on a fresh install, so country rules and the
	// attack map work out of the box rather than after a signup.
	if provider == "dbip" {
		// DB-IP publishes one file per month, on the 1st, and never
		// touches it again -- last-modified on this month's copy is
		// 06:48 on the 1st. So once the current month's file is the one
		// already stored, a scheduled refresh has nothing to collect,
		// and downloading it again would be 8 MB a week to arrive at a
		// byte-identical result.
		if !force {
			if cur, cerr := s.Store.GeoIPInfo(ctx, tenant); cerr == nil && cur != nil {
				if cur.Filename == dbipName(time.Now().UTC()) {
					return nil
				}
			}
		}
		body, name, derr := dbipGeoIP(ctx)
		if derr != nil {
			return derr
		}
		// The filename alone. The screen prints the origin on the next
		// line, so carrying it in the name too read as
		// "...mmdb from DB-IP, free edition / from DB-IP's free edition".
		return s.Store.SaveGeoIPFrom(ctx, tenant, name, body, "dbip")
	}

	edition, _, key, cerr := s.Store.GeoIPCredential(ctx, tenant)
	if cerr != nil || strings.TrimSpace(key) == "" {
		return fmt.Errorf("no MaxMind licence key is configured, and this " +
			"installation is set to use MaxMind rather than DB-IP's free " +
			"database or the copy CrowdSec keeps")
	}
	if edition == "" {
		edition = "GeoLite2-Country"
	}
	u := "https://download.maxmind.com/app/geoip_download?" + url.Values{
		"edition_id":  {edition},
		"license_key": {key},
		"suffix":      {"tar.gz"},
	}.Encode()

	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	resp, derr := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if derr != nil {
		return fmt.Errorf("could not reach MaxMind: %w", derr)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("MaxMind refused the licence key")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("MaxMind answered %s", resp.Status)
	}

	// The download is a tar.gz holding one .mmdb among readmes and
	// checksums; take that and nothing else.
	gz, gerr := gzip.NewReader(io.LimitReader(resp.Body, 256<<20))
	if gerr != nil {
		return fmt.Errorf("the download is not gzip: %w", gerr)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var body []byte
	var name string
	for {
		h, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return fmt.Errorf("the archive could not be read: %w", terr)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".mmdb") {
			continue
		}
		b, rerr := io.ReadAll(io.LimitReader(tr, 512<<20))
		if rerr != nil {
			return fmt.Errorf("the database could not be read: %w", rerr)
		}
		body, name = b, h.Name[strings.LastIndex(h.Name, "/")+1:]
		break
	}
	if len(body) == 0 {
		return fmt.Errorf("the archive contained no .mmdb file")
	}
	// Validated exactly as an uploaded one is: a file that is not a
	// GeoIP database would take nginx down at the next reload, and a
	// scheduled job must never be the thing that does that.
	return s.Store.SaveGeoIPFrom(ctx, tenant, name, body, "maxmind")
}

// A ticker does not fire until a whole interval has passed, so a
// process restarted more often than its own interval never runs this
// at all. An installation that reboots nightly would never renew a
// certificate, and nobody would see an error, because nothing ran.
// The work asks the database what is due, so running it once at
// startup costs a query when there is nothing to do.
//
// GeoIPRefreshLoop keeps the database current for anyone who asked.
func (s *Service) GeoIPRefreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	s.refreshDueGeoIP(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.refreshDueGeoIP(ctx)
		}
	}
}

func (s *Service) refreshDueGeoIP(ctx context.Context) {
	due, err := s.Store.GeoIPDueForRefresh(ctx)
	if err != nil {
		return
	}
	for _, tid := range due {
		_ = s.RefreshGeoIP(ctx, tid)
	}
}
