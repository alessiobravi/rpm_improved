package service

import (
	"context"
	"fmt"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
)

// expiryThresholds are the days-remaining marks that raise an alert. Several,
// because one warning at seven days is a warning somebody is on holiday for.
var expiryThresholds = []int{21, 14, 7, 3, 1, 0}

// AlertLoop raises alerts on a timer and remembers what it has already sent.
//
// Hourly rather than per minute: these are conditions that change over days,
// and an alerting system that repeats itself gets muted. A muted alert is
// worse than none, because everyone believes it is still working.
func (s *Service) AlertLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	s.runAlerts(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.runAlerts(ctx)
		}
	}
}

func (s *Service) runAlerts(ctx context.Context) {
	s.eachTenant(ctx, "alerts", s.runAlertsFor)
}

func (s *Service) runAlertsFor(ctx context.Context, tid int64) {
	// Lapse unanswered unblock requests on the same timer. It is a
	// sweep, not an alert, but it belongs to the same "things that go
	// stale" job and needs no loop of its own.
	if n, xerr := s.Store.ExpireUnblockRequests(ctx); xerr == nil && n > 0 {
		s.logf("expired %d unanswered unblock request(s)", n)
	}

	targets, err := s.Store.NotificationTargets(ctx, tid)
	if err != nil {
		return
	}

	certs, err := s.Store.Certificates(ctx, tid)
	if err == nil {
		for _, c := range certs {
			if c.DaysLeft == nil || c.HostCount == 0 {
				// An unused certificate expiring is not an incident.
				continue
			}
			d := *c.DaysLeft
			mark, ok := thresholdFor(d)
			if !ok {
				continue
			}
			sev := "warning"
			if d <= 3 {
				sev = "critical"
			}
			title := fmt.Sprintf("Certificate %s expires in %d day(s)", c.NiceName, d)
			if d < 0 {
				title = fmt.Sprintf("Certificate %s EXPIRED %d day(s) ago", c.NiceName, -d)
				sev = "critical"
			}
			s.raise(ctx, tid, targets, fmt.Sprintf("cert:%d:%d", c.ID, mark), notify.Event{
				Kind: "certificate.expiring", Severity: sev, Title: title,
				Detail: fmt.Sprintf("%d host(s) use it. Provider %s.", c.HostCount, c.Provider),
				Data:   map[string]any{"certificate_id": c.ID, "days_left": d},
			})
		}
	}

	// A node that answers but is not enforcing is the quiet failure this
	// whole project is about, so it alerts even though nothing is "down".
	if nodes, err := s.Nodes(ctx, tid); err == nil {
		for _, n := range nodes {
			if !n.Reachable {
				s.raise(ctx, tid, targets, fmt.Sprintf("node-down:%d:%s", n.ID, today()), notify.Event{
					Kind: "node.unreachable", Severity: "critical",
					Title:  "Proxy " + n.Name + " is unreachable",
					Detail: n.Error,
				})
				continue
			}
			if n.Drifted > 0 {
				s.raise(ctx, tid, targets, fmt.Sprintf("drift:%d:%s", n.ID, today()), notify.Event{
					Kind: "node.drifted", Severity: "warning",
					Title:  fmt.Sprintf("%d host(s) on %s differ from what was sent", n.Drifted, n.Name),
					Detail: "Something changed the configuration on that node outside this panel.",
				})
			}
		}
	}

	if hh, err := s.Store.Health(ctx, tid); err == nil {
		for _, h := range hh {
			if h.BackendOK != nil && !*h.BackendOK {
				s.raise(ctx, tid, targets, fmt.Sprintf("backend:%d:%s", h.HostID, today()), notify.Event{
					Kind: "backend.down", Severity: "critical",
					Title:  "Backend for " + h.Domain + " is not answering",
					Detail: h.BackendDetail,
				})
			}
		}
	}
	s.Store.PruneNotificationHistory(ctx)
}

// thresholdFor maps days remaining to the threshold it has crossed, so an
// alert fires once per mark rather than once per day.
func thresholdFor(days int) (int, bool) {
	for _, t := range expiryThresholds {
		if days == t {
			return t, true
		}
	}
	if days < 0 {
		return -1, true // expired: one alert per day, via the dedupe key
	}
	return 0, false
}

func today() string { return time.Now().UTC().Format("2006-01-02") }

func (s *Service) raise(ctx context.Context, tenant int64, targets []notify.Target,
	dedupe string, e notify.Event) {

	fresh, err := s.Store.MarkNotified(ctx, tenant, dedupe)
	if err != nil || !fresh {
		return
	}
	e.At = time.Now().UTC().Format(time.RFC3339)

	// Nowhere to send it is itself worth saying. Raising alerts into a void
	// is the failure mode this is meant to prevent.
	if len(targets) == 0 {
		s.logf("alert with no delivery target configured: %s — %s", e.Title, e.Detail)
		return
	}
	// The relay belongs to the organisation this alert is about, not to
	// the installation. A failure to read it is not fatal here: a webhook
	// or Telegram target needs no relay, and refusing to deliver those
	// because mail is misconfigured would lose the alert twice over.
	relay, rerr := s.RelayFor(ctx, tenant)
	if rerr != nil {
		s.logf("could not read the mail relay for organisation %d, so email targets "+
			"will report it: %v", tenant, rerr)
	}
	for _, t := range targets {
		if !t.Wants(e.Kind) {
			continue
		}
		if err := notify.Send(ctx, relay, t, e); err != nil {
			s.logf("alert to %s failed: %v", t.Name, err)
			_ = s.Store.RecordNotifyResult(ctx, t.ID, err)
			continue
		}
		_ = s.Store.RecordNotifyResult(ctx, t.ID, nil)
	}
}

// RelayFor reads one organisation's mail relay.
//
// It was environment-only, which made changing it a redeploy. Reading
// it here means a saved change applies to the next alert without a
// restart.
//
// It used to load into a package variable, on the stated grounds that an
// installation has one relay. It returns the value now: with an
// organisation per customer, a global would send every alert through
// whichever relay was saved last.
func (s *Service) RelayFor(ctx context.Context, tid int64) (notify.SMTP, error) {
	cfg, err := s.Store.SMTPGet(ctx, tid)
	if err != nil {
		return notify.SMTP{}, err
	}
	pw, err := s.Store.SMTPPassword(ctx, tid)
	if err != nil {
		return notify.SMTP{}, err
	}
	own := notify.SMTP{
		Host: cfg.Host, Port: cfg.Port, Username: cfg.Username, Password: pw,
		From: cfg.From, HELO: cfg.HELO,
		StartTLS:           cfg.Security == "starttls",
		Implicit:           cfg.Security == "implicit",
		InsecureSkipVerify: cfg.SkipVerify,
	}
	// An organisation with no relay of its own falls back to the
	// installation's, which is how every single-organisation
	// installation has always worked: RPM_SMTP_HOST set once, no row in
	// the database. Without this, saving any other alert setting would
	// have silently stopped mail that had been working for months.
	if !own.Configured() {
		return s.EnvRelay, nil
	}
	return own, nil
}
