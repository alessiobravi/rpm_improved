package service

import (
	"context"
	"time"

	"github.com/alessiobravi/rpm_improved/core/internal/store"
)

// RetentionLoop ages out personal data on a timer.
//
// Daily rather than hourly: nothing here is urgent, and a delete
// sweep across the attack table is the one query that can be felt on
// a busy fleet. It runs once at startup too, so an installation that
// has been off for a month does not wait another day.
func (s *Service) RetentionLoop(ctx context.Context, r store.Retention) {
	run := func() {
		got, err := s.Store.Prune(ctx, r)
		if err != nil {
			s.logf("retention sweep failed: %v", err)
			return
		}
		for table, n := range got {
			s.logf("retention: removed %d row(s) from %s", n, table)
		}
	}
	run()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
