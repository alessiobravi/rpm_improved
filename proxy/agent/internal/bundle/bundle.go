// Package bundle manages versioned, self-contained nginx configuration
// bundles on a node: staging an uploaded archive, flipping `current` to point
// at a revision atomically, and rolling back.
package bundle

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type Manager struct {
	Root string // e.g. /var/lib/rpm
}

func New(root string) *Manager { return &Manager{Root: root} }

func (m *Manager) stagingDir(rev int64) string {
	return filepath.Join(m.Root, "staging", strconv.FormatInt(rev, 10))
}
func (m *Manager) bundleDir(rev int64) string {
	return filepath.Join(m.Root, "bundles", strconv.FormatInt(rev, 10))
}
func (m *Manager) currentLink() string  { return filepath.Join(m.Root, "current") }
func (m *Manager) previousLink() string { return filepath.Join(m.Root, "previous") }

func (m *Manager) Init() error {
	for _, d := range []string{"staging", "bundles"} {
		if err := os.MkdirAll(filepath.Join(m.Root, d), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// StagedPath is the prefix `nginx -t` runs against for a candidate revision.
func (m *Manager) StagedPath(rev int64) string { return m.stagingDir(rev) }

// Stage extracts a gzipped tar into staging/<rev>, replacing anything there.
//
// The archive arrives over the network, so extraction is hostile-input handling:
// entries that escape the destination, absolute paths, symlinks and device nodes
// are rejected rather than sanitised, because a bundle has no legitimate reason
// to contain them.
func (m *Manager) Stage(rev int64, r io.Reader) error {
	if rev <= 0 {
		return errors.New("rev must be positive")
	}
	dst := m.stagingDir(rev)
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("bundle is not gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read bundle: %w", err)
		}
		name := filepath.Clean(hdr.Name)
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("bundle entry escapes destination: %q", hdr.Name)
		}
		target := filepath.Join(dst, name)
		// Belt and braces: the cleaned join must still live under dst.
		if rel, err := filepath.Rel(dst, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("bundle entry escapes destination: %q", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("bundle entry %q has disallowed type %q", hdr.Name, string(hdr.Typeflag))
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "nginx.conf")); err != nil {
		return errors.New("bundle has no nginx.conf at its root")
	}
	return nil
}

// Activate moves a staged revision into bundles/ and points `current` at it.
// The flip is a rename over the symlink, which is atomic: nginx never observes
// a half-written or missing target.
func (m *Manager) Activate(rev int64) (prev int64, err error) {
	src := m.stagingDir(rev)
	dst := m.bundleDir(rev)
	if _, err := os.Stat(src); err == nil {
		_ = os.RemoveAll(dst)
		if err := os.Rename(src, dst); err != nil {
			return 0, fmt.Errorf("promote staging to bundles: %w", err)
		}
	} else if _, err := os.Stat(dst); err != nil {
		return 0, fmt.Errorf("revision %d is neither staged nor activated before", rev)
	}
	prev = m.Current()
	if err := m.point(m.currentLink(), dst); err != nil {
		return 0, err
	}
	if prev > 0 && prev != rev {
		_ = m.point(m.previousLink(), m.bundleDir(prev))
	}
	return prev, nil
}

func (m *Manager) point(link, target string) error {
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (m *Manager) revFromLink(link string) int64 {
	t, err := os.Readlink(link)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(filepath.Base(t), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func (m *Manager) Current() int64  { return m.revFromLink(m.currentLink()) }
func (m *Manager) Previous() int64 { return m.revFromLink(m.previousLink()) }

func (m *Manager) Staged() []int64  { return m.listDir(filepath.Join(m.Root, "staging")) }
func (m *Manager) Bundles() []int64 { return m.listDir(filepath.Join(m.Root, "bundles")) }

func (m *Manager) listDir(dir string) []int64 {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []int64
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if n, err := strconv.ParseInt(e.Name(), 10, 64); err == nil {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Prune keeps the newest n bundles plus whatever current and previous point at.
func (m *Manager) Prune(keep int) {
	if keep < 1 {
		keep = 1
	}
	all := m.Bundles()
	protected := map[int64]bool{m.Current(): true, m.Previous(): true}
	if len(all) <= keep {
		return
	}
	for _, rev := range all[:len(all)-keep] {
		if protected[rev] {
			continue
		}
		_ = os.RemoveAll(m.bundleDir(rev))
	}
}

// Manifest is what a bundle declares about itself: which revision it is, the
// WAF mode it was rendered for, and where its policy and loopback listener
// live. The node reads it rather than assuming.
type Manifest struct {
	Revision int64  `json:"revision"`
	WAFMode  string `json:"waf_mode"`
	// ProbePort is the loopback listener nginx serves request counters and
	// CrowdSec status on. Not an attack surface and not reachable off-box.
	ProbePort  int    `json:"probe_port"`
	PolicyFile string `json:"policy_file"`
}

// ReadManifest looks in the activated bundle first, then staging.
func (m *Manifest) applyDefaults() {
	if m.ProbePort == 0 {
		m.ProbePort = 8081
	}
	if m.PolicyFile == "" {
		m.PolicyFile = "appsec/local_policy.yaml"
	}
}

func (mgr *Manager) ReadManifest(rev int64) (Manifest, bool) {
	for _, dir := range []string{mgr.bundleDir(rev), mgr.stagingDir(rev)} {
		b, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		if err != nil {
			continue
		}
		var m Manifest
		if err := json.Unmarshal(b, &m); err != nil {
			continue
		}
		m.applyDefaults()
		return m, true
	}
	return Manifest{ProbePort: 8081,
		PolicyFile: "appsec/local_policy.yaml"}, false
}

// SyncPolicy copies the activated bundle's WAF policy to the directory the
// open-appsec agent watches. Written to a temp file and renamed, so the agent
// never observes a half-written policy and reloads a truncated one.
func (mgr *Manager) SyncPolicy(rev int64, destDir, policyFile string) error {
	if destDir == "" {
		return nil
	}
	src := filepath.Join(mgr.bundleDir(rev), policyFile)
	body, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("bundle has no %s: %w", policyFile, err)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	dst := filepath.Join(destDir, "local_policy.yaml")
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}

	// The inspection window travels beside the policy.
	//
	// A watcher in the agent's container reads this and writes it into
	// the HTTP transaction handler's own configuration, which is the
	// only place the attachment actually reads it from. Absent in a
	// bundle built before the setting existed, which is not an error:
	// the watcher then keeps using whatever it already had.
	ms := filepath.Join(mgr.bundleDir(rev), "appsec", "fail-open-ms")
	if val, err := os.ReadFile(ms); err == nil {
		d := filepath.Join(destDir, "fail-open-ms")
		t := d + ".tmp"
		if err := os.WriteFile(t, val, 0o644); err != nil {
			return err
		}
		if err := os.Rename(t, d); err != nil {
			return err
		}
	}
	return nil
}

// SyncGeoIP copies the staged GeoIP database to a stable path, for the same
// reason certificates need one: geoip2 resolves its database at configuration
// LOAD time, so nginx -t against the staging tree must already be able to open
// it. A bundle-relative path does not exist yet at that moment.
func (mgr *Manager) SyncGeoIP(rev int64) error {
	src := filepath.Join(mgr.stagingDir(rev), "geoip", "country.mmdb")
	body, err := os.ReadFile(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no country rules in this fleet
		}
		return err
	}
	dst := filepath.Join(mgr.Root, "geoip")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	out := filepath.Join(dst, "country.mmdb")
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return err
	}
	// Renamed into place so a reload never sees a half-written database.
	return os.Rename(tmp, out)
}

// CurrentDir is the live bundle's directory, resolved through the symlink.
// Readers that want to know what is actually being served must look here
// rather than at the last bundle delivered: those are the two things drift
// detection exists to tell apart.
func (m *Manager) CurrentDir() string {
	rev := m.Current()
	if rev == 0 {
		return ""
	}
	return m.bundleDir(rev)
}

// CertsDir is where certificate material lives: a stable path, outside any
// one bundle.
//
// It cannot live inside the bundle. nginx -t runs against the STAGING tree
// while the config refers to the live path, so a bundle-relative certificate
// does not exist yet at validation time and every TLS host fails to validate.
// A stable directory resolves identically during validation and at runtime.
func (mgr *Manager) CertsDir() string { return filepath.Join(mgr.Root, "certs") }

// SyncCerts copies a staged bundle's certificates to that stable directory.
// Run at STAGE time, before validation, so the files exist when nginx -t looks
// for them.
//
// Material is keyed by certificate id, so a rollback keeps whatever is newest:
// rolling a configuration back should not also roll a renewal back and start
// serving a certificate that is closer to expiry.
func (mgr *Manager) SyncCerts(rev int64) error {
	src := filepath.Join(mgr.stagingDir(rev), "certs")
	entries, err := os.ReadDir(src)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // a bundle with no TLS hosts
		}
		return err
	}
	dst := mgr.CertsDir()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		// Keys stay 0600. A private key readable by anything else on the box
		// is a private key you have to assume is no longer private.
		mode := os.FileMode(0o644)
		if strings.HasSuffix(e.Name(), ".key") {
			mode = 0o600
		}
		out := filepath.Join(dst, e.Name())
		tmp := out + ".tmp"
		if err := os.WriteFile(tmp, body, mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, out); err != nil {
			return err
		}
	}
	return nil
}

// FixWorkerReadable makes files that nginx WORKERS read owned by the worker
// user.
//
// This is not the same as certificates. The nginx master process reads
// ssl_certificate at startup and reload, and the master is root, so 0600 root
// is correct there. auth_basic_user_file is opened per request by an
// unprivileged worker, so a root-owned 0640 file produces
// "open() ... failed (13: Permission denied)" and a 500 to the visitor --
// which looks like a broken backend, not a permissions problem.
//
// Ownership is changed rather than the mode loosened: the hashes stay
// unreadable to anything else in the container.
func (m *Manager) FixWorkerReadable(rev int64, workerUser string) error {
	dir := filepath.Join(m.stagingDir(rev), "auth")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no access lists in this bundle
		}
		return err
	}
	u, err := user.Lookup(workerUser)
	if err != nil {
		// No such user: fall back to a readable mode rather than shipping a
		// bundle that 500s on every authenticated request.
		for _, e := range entries {
			_ = os.Chmod(filepath.Join(dir, e.Name()), 0o644)
		}
		return nil
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if err := os.Chown(dir, uid, gid); err != nil {
		return err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if err := os.Chown(p, uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o640); err != nil {
			return err
		}
	}
	return nil
}
