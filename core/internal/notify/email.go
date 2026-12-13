package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"
)

// SMTP is the relay alerts go through. Zero value means not configured,
// and an unconfigured email target refuses loudly rather than dropping
// the alert — an alert nobody receives and nobody is told about is worse
// than no alerting at all.
type SMTP struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	// StartTLS upgrades a plaintext connection. The default for 587.
	StartTLS bool
	// Implicit wraps the connection in TLS from the first byte. Port 465.
	Implicit bool
	// InsecureSkipVerify is for a relay with a private certificate. Named
	// so nobody sets it by accident.
	InsecureSkipVerify bool
	// HELO is what we announce. Some relays reject a name they cannot
	// resolve, which is a confusing failure to debug from the far end.
	HELO string
}

func (s SMTP) Configured() bool { return s.Host != "" && s.From != "" }

// Relay is set once at startup. A package variable rather than plumbing
// it through every call: there is exactly one relay per installation, and
// threading it through the alert loop bought nothing.
var Relay SMTP

func sendEmail(ctx context.Context, t Target, e Event) error {
	if !Relay.Configured() {
		return errors.New(
			"no mail relay is configured, so this alert was NOT sent. Set RPM_SMTP_HOST " +
				"and RPM_SMTP_FROM, or use a webhook")
	}
	to := strings.TrimSpace(t.Target)
	if to == "" {
		return errors.New("this target has no address")
	}
	// Parsed, not just trimmed. A carriage return or newline inside
	// the address ends the SMTP command and the To: header early, and
	// a relay reads what follows as the next command or header -- a
	// second RCPT, a Bcc. TrimSpace does not touch one in the middle.
	if _, perr := mail.ParseAddress(to); perr != nil {
		return fmt.Errorf("this target is not a usable address: %w", perr)
	}

	subject := e.Title
	if subject == "" {
		subject = "RPM Improved alert"
	}
	// Encoded, because a subject with an accented character arrives as
	// mojibake otherwise and the first thing anyone does is distrust the
	// whole alert.
	msg := buildMessage(Relay.From, to, mime.QEncoding.Encode("utf-8", subject), e)

	port := Relay.Port
	if port == 0 {
		if Relay.Implicit {
			port = 465
		} else {
			port = 587
		}
	}
	addr := net.JoinHostPort(Relay.Host, fmt.Sprint(port))

	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	tlsCfg := &tls.Config{
		ServerName:         Relay.Host,
		InsecureSkipVerify: Relay.InsecureSkipVerify,
		MinVersion:         tls.VersionTLS12,
	}
	if Relay.Implicit {
		conn, err = tls.DialWithDialer(d, "tcp", addr, tlsCfg)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("could not reach the mail relay at %s: %w", addr, err)
	}
	defer conn.Close()

	// The context cannot cancel an in-flight SMTP conversation, so the
	// deadline does the work instead.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}

	c, err := smtp.NewClient(conn, Relay.Host)
	if err != nil {
		return fmt.Errorf("the relay did not greet us: %w", err)
	}
	defer c.Close()

	helo := Relay.HELO
	if helo == "" {
		helo = "localhost"
	}
	if err := c.Hello(helo); err != nil {
		return fmt.Errorf("the relay rejected our HELO %q: %w", helo, err)
	}

	if !Relay.Implicit && Relay.StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New(
				"STARTTLS was asked for and the relay does not offer it. The password and " +
					"the alert would cross the network in the clear, so nothing was sent")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("STARTTLS failed: %w", err)
		}
	}

	if Relay.Username != "" {
		// Refuse to send credentials over a connection that is not
		// encrypted. A relay that wants a password in the clear is a
		// relay that will leak it.
		if _, isTLS := c.TLSConnectionState(); !isTLS {
			return errors.New(
				"a username is set but the connection is not encrypted; the password would " +
					"cross the network in the clear. Enable STARTTLS or use port 465")
		}
		auth := smtp.PlainAuth("", Relay.Username, Relay.Password, Relay.Host)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("the relay refused these credentials: %w", err)
		}
	}

	if err := c.Mail(Relay.From); err != nil {
		return fmt.Errorf("the relay refused the sender %q: %w", Relay.From, err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("the relay refused the recipient %q: %w", to, err)
	}
	wr, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wr.Write([]byte(msg)); err != nil {
		return err
	}
	if err := wr.Close(); err != nil {
		return fmt.Errorf("the relay rejected the message: %w", err)
	}
	return c.Quit()
}

// hdr strips the two characters that end a header line. The caller
// validates the address and encodes the subject, so this should never
// have anything to remove -- it is here because the cost of being
// wrong about that is an attacker-chosen Bcc on every alert, and the
// cost of the guard is nothing.
func hdr(v string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, v)
}

// buildMessage writes a plain-text message with the headers a relay and a
// spam filter both expect.
func buildMessage(from, to, subject string, e Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", hdr(from))
	fmt.Fprintf(&b, "To: %s\r\n", hdr(to))
	fmt.Fprintf(&b, "Subject: %s\r\n", hdr(subject))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\r\n")
	// Marks this as automated, so a holiday responder does not reply to
	// it and a mail loop does not start.
	fmt.Fprintf(&b, "Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&b, "X-Auto-Response-Suppress: All\r\n")
	b.WriteString("\r\n")

	if e.Detail != "" {
		b.WriteString(e.Detail + "\r\n\r\n")
	}
	if e.Kind != "" {
		fmt.Fprintf(&b, "Event:    %s\r\n", e.Kind)
	}
	if e.Severity != "" {
		fmt.Fprintf(&b, "Severity: %s\r\n", e.Severity)
	}
	at := e.At
	if at == "" {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "At:       %s\r\n", at)
	for k, v := range e.Data {
		fmt.Fprintf(&b, "%-9s %v\r\n", k+":", v)
	}
	b.WriteString("\r\nSent by RPM Improved. Nobody reads replies to this address.\r\n")

	return dotStuff(b.String())
}

// dotStuff doubles the leading dot of every line, as RFC 5321
// requires of a DATA section.
//
// This replaced a ReplaceAll of "\r\n.\r\n", which looked right and
// was not. Matches do not overlap, so in "\r\n.\r\n.\r\n" the first
// one consumed the newline the second needed and the second dot line
// went out bare -- ending DATA early and handing the relay the rest
// of the message to read as SMTP commands, which is the exact thing
// the line was written to prevent. Two dot-only lines in a row is
// all it took.
//
// Going line by line also covers the case the original never
// considered: a line that merely STARTS with a dot, which a relay
// strips a character from.
func dotStuff(msg string) string {
	lines := strings.Split(msg, "\r\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ".") {
			lines[i] = "." + l
		}
	}
	return strings.Join(lines, "\r\n")
}
