// Package geoip validates a MaxMind-format database before it is distributed.
//
// A corrupt or truncated file is worth catching here: nginx refuses to load
// with an unreadable geoip2 database, so accepting one would take every proxy
// in the fleet down at the next reload.
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// metadataMarker separates the data section from the metadata in the MaxMind
// DB file format. The metadata is the LAST occurrence in the file.
var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

type Metadata struct {
	DatabaseType string
	BuildEpoch   int64
	NodeCount    uint32
	RecordSize   uint16
	IPVersion    uint16
}

// Parse reads just enough of the header to be confident the file is a real
// MaxMind database and to report what kind. It deliberately does not pull in
// a reader library: the proxy does the lookups, this only has to refuse
// rubbish.
func Parse(b []byte) (*Metadata, error) {
	if len(b) < 64 {
		return nil, errors.New("this file is too small to be a GeoIP database")
	}
	idx := bytes.LastIndex(b, metadataMarker)
	if idx < 0 {
		return nil, errors.New(
			"this is not a MaxMind-format database (.mmdb); a CSV or a zip has to be converted first")
	}
	m := &Metadata{}
	decodeMap(b[idx+len(metadataMarker):], m)
	if m.DatabaseType == "" {
		return nil, errors.New("the database header is unreadable; the file may be truncated")
	}
	if m.NodeCount == 0 {
		return nil, errors.New("the database contains no entries")
	}
	return m, nil
}

// decodeMap reads the metadata map.
//
// The size field means different things per type: for a string it is a byte
// count, but for a map or an array it is an ENTRY count. Treating those alike
// desynchronises the reader at the first nested value -- real databases carry
// a "description" map and a "languages" array -- and every field after it is
// then lost. That bug looks exactly like a corrupt file, so it is worth the
// extra care here.
func decodeMap(b []byte, m *Metadata) {
	d := &dec{b: b}
	kind, entries, ok := d.ctl()
	if !ok || kind != tMap {
		return
	}
	for i := 0; i < entries; i++ {
		kk, ks, ok := d.ctl()
		if !ok || kk != tString {
			return
		}
		key, ok := d.take(ks)
		if !ok {
			return
		}
		vk, vs, ok := d.ctl()
		if !ok {
			return
		}
		switch string(key) {
		case "database_type":
			if v, ok := d.take(vs); ok && vk == tString {
				m.DatabaseType = string(v)
			}
		case "build_epoch":
			if v, ok := d.take(vs); ok {
				m.BuildEpoch = int64(beUint(v))
			}
		case "node_count":
			if v, ok := d.take(vs); ok {
				m.NodeCount = uint32(beUint(v))
			}
		case "record_size":
			if v, ok := d.take(vs); ok {
				m.RecordSize = uint16(beUint(v))
			}
		case "ip_version":
			if v, ok := d.take(vs); ok {
				m.IPVersion = uint16(beUint(v))
			}
		default:
			if !d.skip(vk, vs) {
				return
			}
		}
	}
}

// MaxMind data-format type numbers.
const (
	tExtended = 0
	tPointer  = 1
	tString   = 2
	tDouble   = 3
	tBytes    = 4
	tUint16   = 5
	tUint32   = 6
	tMap      = 7
	tInt32    = 8
	tUint64   = 9
	tUint128  = 10
	tArray    = 11
	tBoolean  = 14
	tFloat    = 15
)

type dec struct {
	b   []byte
	pos int
}

func (d *dec) ctl() (kind byte, size int, ok bool) {
	if d.pos >= len(d.b) {
		return 0, 0, false
	}
	c := d.b[d.pos]
	d.pos++
	kind = c >> 5
	size = int(c & 0x1f)
	if kind == tExtended {
		if d.pos >= len(d.b) {
			return 0, 0, false
		}
		kind = d.b[d.pos] + 7
		d.pos++
	}
	// A pointer's size field encodes the pointer width, not a length.
	if kind == tPointer {
		width := (size >> 3) & 0x3
		if _, ok := d.take(width + 1); !ok {
			return 0, 0, false
		}
		return kind, 0, true
	}
	switch {
	case size == 29:
		v, ok := d.take(1)
		if !ok {
			return 0, 0, false
		}
		size = 29 + int(v[0])
	case size == 30:
		v, ok := d.take(2)
		if !ok {
			return 0, 0, false
		}
		size = 285 + int(binary.BigEndian.Uint16(v))
	case size == 31:
		v, ok := d.take(3)
		if !ok {
			return 0, 0, false
		}
		size = 65821 + int(uint32(v[0])<<16|uint32(v[1])<<8|uint32(v[2]))
	}
	return kind, size, true
}

func (d *dec) take(n int) ([]byte, bool) {
	if n < 0 || d.pos+n > len(d.b) {
		return nil, false
	}
	v := d.b[d.pos : d.pos+n]
	d.pos += n
	return v, true
}

// skip advances past a value of any type, recursing into containers so the
// reader stays aligned.
func (d *dec) skip(kind byte, size int) bool {
	switch kind {
	case tPointer, tBoolean:
		return true // already consumed, or carries no payload
	case tMap:
		for i := 0; i < size; i++ {
			kk, ks, ok := d.ctl()
			if !ok || !d.skip(kk, ks) {
				return false
			}
			vk, vs, ok := d.ctl()
			if !ok || !d.skip(vk, vs) {
				return false
			}
		}
		return true
	case tArray:
		for i := 0; i < size; i++ {
			vk, vs, ok := d.ctl()
			if !ok || !d.skip(vk, vs) {
				return false
			}
		}
		return true
	default:
		_, ok := d.take(size)
		return ok
	}
}

func beUint(v []byte) uint64 {
	var n uint64
	for _, c := range v {
		n = n<<8 | uint64(c)
	}
	return n
}

func (m *Metadata) Describe() string {
	return fmt.Sprintf("%s, %d entries, %d-bit records, IPv%d",
		m.DatabaseType, m.NodeCount, m.RecordSize, m.IPVersion)
}
