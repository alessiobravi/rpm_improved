package service

import (
	"context"
	"fmt"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
)

// AttackRateLoop watches for a site being hit harder than its owner
// said was normal.
//
// Every minute, because that is the unit the threshold is expressed
// in and anything slower would report a burst after it ended. The
// query is one grouped count that excludes sites with no threshold,
// so a fleet where nobody set one is nearly free.
func (s *Service) AttackRateLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkAttackRates(ctx)
		}
	}
}

func (s *Service) checkAttackRates(ctx context.Context) {
	s.eachTenant(ctx, "attack rates", s.checkAttackRatesFor)
}

func (s *Service) checkAttackRatesFor(ctx context.Context, tid int64) {
	over, err := s.Store.AttackRatesOver(ctx, tid)
	if err != nil || len(over) == 0 {
		return
	}
	targets, err := s.Store.NotificationTargets(ctx, tid)
	if err != nil {
		return
	}
	// A sustained attack is one event, not one every minute for an
	// hour. The bucket is the dedupe: at most one alert per site per
	// quarter of an hour, which is often enough to notice and rare
	// enough not to be muted.
	bucket := time.Now().UTC().Truncate(15 * time.Minute).Format("2006-01-02T15:04")
	for _, r := range over {
		name := r.Domain
		if name == "" {
			name = fmt.Sprintf("host %d", r.HostID)
		}
		s.raise(ctx, tid, targets,
			fmt.Sprintf("attackrate.%d.%s", r.HostID, bucket),
			notify.Event{
				Kind:  "host.attack_rate",
				Title: "A site is being attacked",
				Detail: fmt.Sprintf(
					"%s saw %d attacks in the last minute; the alert is set at %d. "+
						"At most one alert per site every fifteen minutes.",
					name, r.PerMinute, r.Threshold),
			})
	}
}
