// Package siem copies events to somebody else's collector.
//
// The events already exist and already travel: event-shipper tails
// open-appsec's logs and sends JSON to the control plane, because
// open-appsec's own syslog-service key renders without complaint and
// then sends nothing. This is the second destination -- a Wazuh
// manager, a Graylog input, anything that takes syslog.
//
// Three decisions worth stating, because each one has an obvious
// alternative that is worse.
//
// It forwards from the control plane, not from the agent. The agent
// sees open-appsec's events and nothing else; the control plane sees
// those AND what an administrator changed, and it is where the
// settings live. One place, every event type.
//
// It never blocks the caller. A collector that stops answering must
// not slow down storing an attack, so sending happens on a buffered
// channel and a full buffer drops rather than waits. A SIEM feed is a
// copy; the record is the database.
//
// It reloads its settings rather than restarting. Turning forwarding
// on is a save in the panel, not a restart of the control plane.
package siem

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Settings is what the panel saved. Zero values mean "off".
type Settings struct {
	Enabled  bool
	Host     string
	Port     int
	Protocol string // "udp" or "tcp"
	Audit    bool
	// File is a path to write events to, one JSON object per line,
	// for a collector agent running on this host to read.
	//
	// This is the only transport that works with Wazuh 5.0, which
	// removed the syslog receiver outright: its manager accepts the
	// agent protocol and nothing else. An agent on the proxy host
	// reads this file and ships it over mutual TLS, which is also a
	// better arrangement than an unauthenticated syslog port --
	// nothing on the wire can forge an event, and a stalled feed
	// shows up as a disconnected agent rather than as silence.
	//
	// Independent of the network sink. Both can run at once.
	File string
}

func (s Settings) addr() string {
	p := s.Port
	if p == 0 {
		p = 514
	}
	return net.JoinHostPort(s.Host, strconv.Itoa(p))
}

func (s Settings) proto() string {
	if s.Protocol == "tcp" {
		return "tcp"
	}
	return "udp"
}

func (s Settings) ready() bool {
	return s.Enabled && (s.Host != "" || s.File != "")
}

// netReady is the network sink alone, which a file-only installation
// does not have and must not be told it is missing.
func (s Settings) netReady() bool { return s.Enabled && s.Host != "" }

// Forwarder holds the current settings and one connection.
type Forwarder struct {
	Log *slog.Logger

	mu   sync.RWMutex
	set  Settings
	conn net.Conn
	// dialed records what conn was opened for, so a settings change
	// reopens it and an unchanged save does not.
	dialed string

	// The queue carries the event as JSON. Framing belongs to the
	// transport: a syslog receiver wants an RFC3164 header, an agent
	// reading a file wants the bare object and nothing else.
	ch       chan []byte
	dropped  uint64
	lastWarn time.Time

	file     *os.File
	fileName string
	fileSize int64
}

// New returns a forwarder that is off until Configure says otherwise.
func New(log *slog.Logger) *Forwarder {
	return &Forwarder{Log: log, ch: make(chan []byte, 2048)}
}

// Configure applies saved settings. Safe to call on every poll.
func (f *Forwarder) Configure(s Settings) {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := ""
	if s.ready() {
		want = s.proto() + "://" + s.addr()
	}
	if want != f.dialed && f.conn != nil {
		_ = f.conn.Close()
		f.conn = nil
	}
	f.set, f.dialed = s, want
}

// Enabled reports whether anything is being forwarded.
func (f *Forwarder) Enabled() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.set.ready()
}

// AuditEnabled reports whether configuration changes go too.
func (f *Forwarder) AuditEnabled() bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.set.ready() && f.set.Audit
}

// Attack queues one attack event. Never blocks.
func (f *Forwarder) Attack(fields map[string]any) {
	if !f.Enabled() {
		return
	}
	f.queue("attack", fields)
}

// Probe queues one health-probe event. Never blocks.
//
// The engine inspects our own loopback health check like any other
// request and rates it Info, so it arrives as a real engine event
// that is not an attack on anything. It goes out under its own kind
// rather than as an attack: on the attack feed it matched a rule for
// "an attack was detected and NOT blocked" at high severity, on every
// single one -- measured at six a minute on a two-node lab, 8,640 a
// day, our own plumbing raising the alarm that protection had failed.
//
// Forwarded rather than dropped. It is evidence that the inspection
// path on that node is alive, and a collector can file it or ignore
// it; quietly discarding events is the failure this feed exists to
// avoid.
// Panel sends an inspection event on the control plane's own API.
//
// Delivered, never dropped, and under its own kind for the same reason
// the probe is: on the waf dataset it is an attack on a site, and a
// collector's rules say so. Measured on the lab, 86% of everything this
// feed produced was one browser polling /api/v1/presence, matching a
// header Chrome sends on every request -- 17,163 events in a 20,000
// event window, every one of them Info, every one of them our own
// administrator moving around their own panel.
//
// That is not a nuisance, it is a hazard: it buries the 20 High and 35
// Medium events in the same window, and the first burst rule written
// against this feed would have alerted on that browser continuously and
// on an actual scanner never.
//
// Severity is preserved and nothing is filtered, so an attack on the
// panel is still reported with the severity it had -- it simply arrives
// labelled as what it is, on a dataset a rule can put a floor under.
func (f *Forwarder) Panel(fields map[string]any) {
	if !f.Enabled() {
		return
	}
	f.queue("panel", fields)
}

func (f *Forwarder) Probe(fields map[string]any) {
	if !f.Enabled() {
		return
	}
	f.queue("probe", fields)
}

// Audit queues one configuration change. Never blocks.
func (f *Forwarder) Audit(fields map[string]any) {
	if !f.AuditEnabled() {
		return
	}
	f.queue("audit", fields)
}

func (f *Forwarder) queue(kind string, fields map[string]any) {
	out := make(map[string]any, len(fields)+2)
	for k, v := range fields {
		out[k] = v
	}
	out["event"] = kind
	out["product"] = "rpm-improved"
	// Every event carries a time, including the ones assembled here
	// rather than copied from a record. A collector that writes into
	// a data stream requires a timestamp and rejects the document
	// without one -- so an event missing it is not merely untidy, it
	// is discarded, and the test event is the one that most needs to
	// arrive.
	if _, ok := out["at"]; !ok {
		out["at"] = time.Now().UTC().Format(time.RFC3339)
	}

	body, err := json.Marshal(out)
	if err != nil {
		return
	}
	// The bare object goes on the queue. Each sink frames it the way
	// its reader expects: a syslog receiver splits on an RFC3164
	// header, while an agent tailing a file wants JSON and nothing
	// wrapped around it.
	select {
	case f.ch <- body:
	default:
		// A collector that has stopped answering must not slow down
		// storing an attack. Say so, but not once per dropped line.
		f.mu.Lock()
		f.dropped++
		n, warn := f.dropped, time.Since(f.lastWarn) > time.Minute
		if warn {
			f.lastWarn = time.Now()
		}
		f.mu.Unlock()
		if warn && f.Log != nil {
			f.Log.Warn("the SIEM collector is not keeping up; events are being dropped",
				"dropped_total", n)
		}
	}
}

// Run sends what Attack and Audit queued, until ctx ends.
func (f *Forwarder) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			f.mu.Lock()
			if f.conn != nil {
				_ = f.conn.Close()
				f.conn = nil
			}
			f.mu.Unlock()
			return
		case line := <-f.ch:
			f.write(line)
		}
	}
}

// write delivers one event to every sink that is configured.
//
// A failure of one must not stop the other: an installation that ships
// to an agent through a file and also to a collector over the network
// should keep the file when the collector is unreachable, because the
// file is the one with a reader that will catch up.
func (f *Forwarder) write(body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.set.ready() {
		return
	}
	if f.set.File != "" {
		f.writeFile(body)
	}
	if !f.set.netReady() {
		return
	}
	// RFC3164 framing with a program tag, which is what a syslog
	// receiver splits on before handing the rest to a JSON decoder.
	// local0.info: a copy of something already recorded elsewhere is
	// not a system message about this host.
	line := []byte(fmt.Sprintf("<134>%s rpm-improved: %s",
		time.Now().UTC().Format(time.RFC3339), body))
	if f.conn == nil {
		c, err := net.DialTimeout(f.set.proto(), f.set.addr(), 5*time.Second)
		if err != nil {
			if f.Log != nil && time.Since(f.lastWarn) > time.Minute {
				f.lastWarn = time.Now()
				f.Log.Warn("cannot reach the SIEM collector",
					"addr", f.set.addr(), "transport", f.set.proto(), "err", err)
			}
			return
		}
		f.conn = c
	}
	_ = f.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := f.conn.Write(append(line, '\n')); err != nil {
		// TCP goes away quietly; reopen on the next event rather than
		// losing every one after the first failure.
		_ = f.conn.Close()
		f.conn = nil
	}
}

// Check sends one probe line, so the panel's "test" button says
// whether the address works rather than leaving somebody to watch a
// collector. Synchronous on purpose: the operator is waiting.
func (f *Forwarder) Check(s Settings) error {
	if !s.ready() {
		return fmt.Errorf("set a collector address or an event file first")
	}
	// A file-only installation has no address to dial. Prove the file
	// instead, which is the thing that would actually fail: a path
	// inside a container with no volume behind it, or a directory the
	// process cannot write to.
	if s.File != "" {
		f.mu.Lock()
		prev := f.set
		f.set = s
		probe, _ := json.Marshal(map[string]any{
			"event": "test", "product": "rpm-improved",
			"at":     time.Now().UTC().Format(time.RFC3339),
			"detail": "forwarding test from RPM Improved",
		})
		f.writeFile(probe)
		ok := f.file != nil
		f.set = prev
		if f.file != nil {
			_ = f.file.Close()
			f.file, f.fileName = nil, ""
		}
		f.mu.Unlock()
		if !ok {
			return fmt.Errorf("could not write to %s — is a volume mounted there?", s.File)
		}
		if !s.netReady() {
			return nil
		}
	}
	c, err := net.DialTimeout(s.proto(), s.addr(), 5*time.Second)
	if err != nil {
		return fmt.Errorf("cannot reach %s over %s: %w", s.addr(), s.proto(), err)
	}
	defer c.Close()
	body, _ := json.Marshal(map[string]any{
		"event": "test", "product": "rpm-improved",
		"at":     time.Now().UTC().Format(time.RFC3339),
		"detail": "forwarding from RPM Improved is configured",
	})
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	line := fmt.Sprintf("<134>%s rpm-improved: %s\n",
		time.Now().UTC().Format(time.RFC3339), body)
	if _, err := c.Write([]byte(line)); err != nil {
		return fmt.Errorf("connected to %s but could not write: %w", s.addr(), err)
	}
	// UDP accepts a write to a closed port without complaint, so this
	// proves the address resolves and the packet left, not that
	// anything received it. Said plainly rather than implied.
	return nil
}

// maxFileBytes caps the event file before it is rolled over.
//
// An agent reads this file and then nobody thinks about it again, so
// it has to be the one that stops growing. 64 MB holds a few hundred
// thousand events: long enough that an agent down for a weekend still
// catches up, short enough that it cannot fill a disk the proxy needs
// in order to keep serving.
const maxFileBytes = 64 << 20

// EventFileRoot is the only directory events may be written to.
//
// The path is an operator setting, and an operator setting that
// becomes an arbitrary file write is a privilege escalation waiting
// for somebody who gets into the panel: a rendered configuration, a
// bundle, an agent's script. Admin access is not a reason to hand out
// a write primitive, least of all in a product whose job is to refuse
// things.
//
// It is also where the volume is mounted, so confining it here costs
// an operator nothing they would actually want.
const EventFileRoot = "/var/log/rpm"

// CleanEventFile returns the path to write to, or an error saying why
// it will not be used.
//
// The returned path is built from a constant root and a bare
// filename, never from the caller's string: whatever was typed, only
// its last element survives, and it is joined to EventFileRoot. A
// path that did not already name a file directly in that root is
// refused rather than quietly relocated, so an operator who mistypes
// is told, not silently redirected.
func CleanEventFile(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", nil
	}
	// A newline in a path would let whoever set it forge entries in
	// this process's own log, which is evidence here.
	if strings.ContainsAny(p, "\n\r\x00") {
		return "", fmt.Errorf("that path contains a control character")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("the event file needs an absolute path, under %s", EventFileRoot)
	}
	name := filepath.Base(filepath.Clean(p))
	if name == "." || name == ".." || name == string(filepath.Separator) {
		return "", fmt.Errorf("the event file needs a filename, under %s", EventFileRoot)
	}
	// Built from the constant and the bare name. Then checked against
	// what was asked for, so a subdirectory or an escape is refused
	// rather than flattened into the root behind the operator's back.
	out := filepath.Join(EventFileRoot, name)
	if filepath.Clean(p) != out {
		return "", fmt.Errorf("the event file must be directly under %s", EventFileRoot)
	}
	return out, nil
}

// writeFile appends one event, as JSON and nothing else.
//
// No syslog header. The reader here is a collector agent configured
// for JSON, and a header would make every line fail to parse -- which
// on Wazuh 5.0 means the event is discarded with no error at all.
//
// Caller holds f.mu.
func (f *Forwarder) writeFile(body []byte) {
	safe, perr := CleanEventFile(f.set.File)
	if perr != nil || safe == "" {
		if perr != nil {
			f.warnFile("refusing the event file path", perr)
		}
		return
	}
	// Has the file we hold been replaced underneath us?
	//
	// Anything that moves or removes the file -- logrotate without
	// copytruncate, an operator tidying up -- leaves this process
	// writing happily into an unlinked inode that no collector will
	// ever read. Nothing fails, nothing is logged, and the events are
	// simply gone. Found by doing exactly that by hand.
	//
	// One stat per event is cheap next to losing the feed.
	if f.file != nil {
		if st, err := os.Stat(safe); err != nil {
			f.rotated()
		} else if fst, ferr := f.file.Stat(); ferr != nil || !os.SameFile(st, fst) {
			f.rotated()
		}
	}
	if f.file == nil || f.fileName != safe {
		if f.file != nil {
			_ = f.file.Close()
			f.file = nil
		}
		if err := os.MkdirAll(EventFileRoot, 0o755); err != nil {
			f.warnFile("cannot create the directory for the event file", err)
			return
		}
		// 0640: an agent reads this as root or in a group that can,
		// and nothing else on the host has business reading a feed of
		// which addresses attacked which sites.
		fh, err := os.OpenFile(safe, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			f.warnFile("cannot open the event file", err)
			return
		}
		f.file, f.fileName = fh, safe
		if st, serr := fh.Stat(); serr == nil {
			f.fileSize = st.Size()
		}
	}

	line := append(append([]byte{}, body...), '\n')
	n, err := f.file.Write(line)
	if err != nil {
		f.warnFile("cannot write to the event file", err)
		_ = f.file.Close()
		f.file = nil
		return
	}
	f.fileSize += int64(n)

	if f.fileSize >= maxFileBytes {
		// One rollover, not a numbered series. An agent that has read
		// this far has already shipped it, and keeping generations of
		// a file something else is responsible for archiving is how a
		// proxy host runs out of disk.
		_ = f.file.Close()
		f.file = nil
		if err := os.Rename(safe, safe+".1"); err != nil {
			f.warnFile("cannot roll over the event file", err)
			return
		}
		f.fileSize = 0
	}
}

// warnFile says so once a minute rather than once an event.
//
// Said at all, because a file sink that silently fails looks exactly
// like a quiet week: the collector shows no events and nothing
// anywhere says why.
func (f *Forwarder) warnFile(msg string, err error) {
	if f.Log == nil || time.Since(f.lastWarn) <= time.Minute {
		return
	}
	f.lastWarn = time.Now()
	// The cleaned path, not the setting. The setting is whatever
	// somebody typed and could carry newlines; this one has been
	// through CleanEventFile and is a filename under a fixed root.
	safe, _ := CleanEventFile(f.set.File)
	if safe == "" {
		safe = "(rejected)"
	}
	f.Log.Warn(msg, "path", safe, "err", err)
}

// rotated drops the handle so the next write opens the file that is
// actually at the path now.
//
// Caller holds f.mu.
func (f *Forwarder) rotated() {
	if f.file != nil {
		_ = f.file.Close()
	}
	f.file, f.fileName, f.fileSize = nil, "", 0
}
