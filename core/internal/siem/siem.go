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
	"strconv"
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

func (s Settings) ready() bool { return s.Enabled && s.Host != "" }

// Forwarder holds the current settings and one connection.
type Forwarder struct {
	Log *slog.Logger

	mu   sync.RWMutex
	set  Settings
	conn net.Conn
	// dialed records what conn was opened for, so a settings change
	// reopens it and an unchanged save does not.
	dialed string

	ch       chan []byte
	dropped  uint64
	lastWarn time.Time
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

	body, err := json.Marshal(out)
	if err != nil {
		return
	}
	// RFC3164 framing with a program tag, which is what a syslog
	// receiver splits on before handing the rest to a JSON decoder.
	// local0.info: a copy of something already recorded elsewhere is
	// not a system message about this host.
	line := []byte(fmt.Sprintf("<134>%s rpm-improved: %s",
		time.Now().UTC().Format(time.RFC3339), body))

	select {
	case f.ch <- line:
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

func (f *Forwarder) write(line []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.set.ready() {
		return
	}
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
		return fmt.Errorf("set the collector's address first")
	}
	c, err := net.DialTimeout(s.proto(), s.addr(), 5*time.Second)
	if err != nil {
		return fmt.Errorf("cannot reach %s over %s: %w", s.addr(), s.proto(), err)
	}
	defer c.Close()
	body, _ := json.Marshal(map[string]any{
		"event": "test", "product": "rpm-improved",
		"message": "forwarding from RPM Improved is configured",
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
