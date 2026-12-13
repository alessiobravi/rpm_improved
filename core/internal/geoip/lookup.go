package geoip

import (
	"fmt"
	"net"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

// Reader answers "which country is this address in".
//
// Resolved when a map is drawn rather than when an event is stored.
// Storing it would mean a lookup on the ingest path, which runs on
// every request an attack matches — the busiest moment there is — to
// answer a question almost no event is ever asked. The cost belongs
// with the person looking at the map.
type Reader struct {
	mu  sync.RWMutex
	db  *maxminddb.Reader
	key string
}

var shared Reader

// Load swaps in a database. The key is its digest: loading the same
// bytes twice is free, and a refreshed database replaces the old one
// without a restart.
func Load(body []byte, key string) error {
	shared.mu.RLock()
	same := shared.key == key && shared.db != nil
	shared.mu.RUnlock()
	if same {
		return nil
	}
	r, err := maxminddb.FromBytes(body)
	if err != nil {
		return fmt.Errorf("this is not a readable MaxMind database: %w", err)
	}
	shared.mu.Lock()
	old := shared.db
	shared.db, shared.key = r, key
	shared.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func Ready() bool {
	shared.mu.RLock()
	defer shared.mu.RUnlock()
	return shared.db != nil
}

// Country is the ISO code, or "" when the address is not in the
// database — a private range, or simply absent. Never a guess.
func Country(ip string) string {
	shared.mu.RLock()
	db := shared.db
	shared.mu.RUnlock()
	if db == nil {
		return ""
	}
	addr := net.ParseIP(ip)
	if addr == nil {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		RegisteredCountry struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"registered_country"`
	}
	if err := db.Lookup(addr, &rec); err != nil {
		return ""
	}
	if rec.Country.ISOCode != "" {
		return rec.Country.ISOCode
	}
	// Some ranges carry only the registering country. Better than
	// nothing, and the map says which it is.
	return rec.RegisteredCountry.ISOCode
}

// Where places an address: latitude, longitude and country. Used to
// guess where the fleet itself sits, which is a question asked once
// per screen rather than once per event.
func Where(ip string) (float64, float64, string, bool) {
	shared.mu.RLock()
	db := shared.db
	shared.mu.RUnlock()
	if db == nil {
		return 0, 0, "", false
	}
	addr := net.ParseIP(ip)
	if addr == nil {
		return 0, 0, "", false
	}
	var rec struct {
		Location struct {
			Lat float64 `maxminddb:"latitude"`
			Lon float64 `maxminddb:"longitude"`
		} `maxminddb:"location"`
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := db.Lookup(addr, &rec); err != nil {
		return 0, 0, "", false
	}
	if rec.Location.Lat == 0 && rec.Location.Lon == 0 {
		// A Country-edition database has no coordinates at all. The
		// country is still worth returning; the caller decides.
		return 0, 0, rec.Country.ISOCode, false
	}
	return rec.Location.Lat, rec.Location.Lon, rec.Country.ISOCode, true
}
