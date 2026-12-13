// Package events receives attack reports from open-appsec.
//
// open-appsec emits JSON to stdout or to a syslog service. stdout belongs to
// a different container from the agent, so syslog is the route that works
// without scraping somebody else's log stream.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Event is the subset worth storing. open-appsec sends a large envelope; most
// of it is routing metadata that is identical on every event.
type Event struct {
	At         time.Time
	Host       string
	SourceIP   string
	Method     string
	URI        string
	Action     string // Prevent | Detect
	Severity   string
	Confidence string
	AttackType string
	Matched    string
	Sample     string
	Location   string
	Rule       string
	Practice   string
	Threat     int
	EventID    string
	// AgentID identifies the open-appsec agent that shipped this.
	// It is the only stable thing in the event that says where it came
	// from: the syslog source is the agent container, which is not the
	// proxy and matches no node.
	AgentID string
	Raw     json.RawMessage
}

// envelope mirrors what the agent actually sends.
//
// Field names are taken from observed output, not from documentation. The
// first version guessed "eventId" for the incident reference and got an empty
// string on every event -- which would have made the one lookup a
// wrongly-blocked visitor can perform fail silently. It is eventReferenceId.
type envelope struct {
	EventTime     string `json:"eventTime"`
	EventName     string `json:"eventName"`
	EventSeverity string `json:"eventSeverity"`
	EventData     struct {
		SourceIP         string `json:"sourceIP"`
		HTTPHostName     string `json:"httpHostName"`
		HTTPMethod       string `json:"httpMethod"`
		HTTPURIPath      string `json:"httpUriPath"`
		HTTPURIQuery     string `json:"httpUriQuery"`
		SecurityAction   string `json:"securityAction"`
		WaapIncidentType string `json:"waapIncidentType"`
		MatchedParameter string `json:"matchedParameter"`
		MatchedLocation  string `json:"matchedLocation"`
		// The payload that triggered the match. Attacker-controlled: stored
		// as data and never interpolated into anything that executes.
		MatchedSample   string `json:"matchedSample"`
		EventConfidence string `json:"eventConfidence"`
		// The identifier printed on the block page.
		ReferenceID string `json:"eventReferenceId"`
		// Which rule and practice actually applied -- the per-event proof
		// that a host's own mode was in force, rather than the default.
		RuleName     string `json:"ruleName"`
		PracticeName string `json:"practiceName"`
		ThreatLevel  int    `json:"waapCalculatedThreatLevel"`
	} `json:"eventData"`
	// Who shipped it. The syslog source address is the open-appsec
	// agent container, which is not the proxy and matches no node, so
	// this is the only stable origin the event carries.
	EventSource struct {
		AgentID string `json:"agentId"`
	} `json:"eventSource"`
}

// Parse turns one line into an Event, or reports that it is not an attack.
//
// open-appsec emits operational events on the same channel -- policy loaded,
// agent started. Storing those as attacks would make every graph meaningless,
// so anything without a security action is dropped.
func Parse(line []byte) (*Event, error) {
	line = trimSyslogPrefix(line)
	if len(line) == 0 || line[0] != '{' {
		return nil, errors.New("not JSON")
	}
	var e envelope
	if err := json.Unmarshal(line, &e); err != nil {
		return nil, err
	}
	action := e.EventData.SecurityAction
	if action == "" {
		return nil, errNotAnAttack
	}
	at, err := time.Parse("2006-01-02T15:04:05.000", e.EventTime)
	if err != nil {
		at = time.Now().UTC()
	}
	uri := e.EventData.HTTPURIPath
	if q := e.EventData.HTTPURIQuery; q != "" {
		uri += "?" + q
	}
	matched := strings.TrimSpace(e.EventData.MatchedParameter)
	return &Event{
		At: at.UTC(), Host: e.EventData.HTTPHostName, SourceIP: e.EventData.SourceIP,
		Method: e.EventData.HTTPMethod, URI: uri, Action: action,
		Severity: e.EventSeverity, Confidence: e.EventData.EventConfidence,
		AttackType: e.EventData.WaapIncidentType, Matched: matched,
		Sample: e.EventData.MatchedSample, Location: e.EventData.MatchedLocation,
		Rule: e.EventData.RuleName, Practice: e.EventData.PracticeName,
		Threat:  e.EventData.ThreatLevel,
		EventID: e.EventData.ReferenceID, AgentID: e.EventSource.AgentID,
		Raw: json.RawMessage(line),
	}, nil
}

var errNotAnAttack = errors.New("not an attack event")

// IsNotAnAttack lets the caller drop operational chatter quietly rather than
// logging a parse failure for every heartbeat.
func IsNotAnAttack(err error) bool { return errors.Is(err, errNotAnAttack) }

// trimSyslogPrefix removes "<134>Nov 24 10:00:00 host tag: " if present. The
// agent sends bare JSON over some transports and a framed line over others.
func trimSyslogPrefix(b []byte) []byte {
	if i := strings.IndexByte(string(b), '{'); i > 0 {
		return b[i:]
	}
	return b
}

// Sink receives parsed events.
type Sink func(ctx context.Context, remote net.Addr, e *Event)

// ListenUDP accepts syslog datagrams. UDP because that is what the agent
// sends by default, and because losing an event under load is better than
// blocking the proxy that produced it.
func ListenUDP(ctx context.Context, addr string, sink Sink, onBadLine func(error)) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	// Generous: a long URI with a long query can run past the usual 1 KB.
	buf := make([]byte, 64*1024)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		line := make([]byte, n)
		copy(line, buf[:n])
		e, err := Parse(line)
		if err != nil {
			if !IsNotAnAttack(err) && onBadLine != nil {
				onBadLine(err)
			}
			continue
		}
		sink(ctx, remote, e)
	}
}
