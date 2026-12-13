package service

import (
	"context"
	"fmt"

	"github.com/alessiobravi/rpm_improved/core/internal/notify"
)

// UnblockArrived raises an alert when somebody files an unblock
// request.
//
// Without it the queue is only seen by whoever thinks to look, which
// for a screen most operators never open means a person who asked for
// help waits until someone happens to notice. The dedupe key is the
// day, not the request: a run of requests should be one nudge, not
// one alert each, or the form becomes a way to flood an inbox.
func (s *Service) UnblockArrived(ctx context.Context, tenant int64, ip string) {
	open, err := s.Store.OpenUnblockCount(ctx, tenant)
	if err != nil {
		return
	}
	targets, err := s.Store.NotificationTargets(ctx, tenant)
	if err != nil {
		return
	}
	_ = ip
	detail := fmt.Sprintf(
		"%d unblock request%s waiting. Open Unblock requests to see who and decide.",
		open, map[bool]string{true: "", false: "s"}[open == 1])
	s.raise(ctx, tenant, targets, "unblock."+today(), notify.Event{
		Kind:   "unblock.requested",
		Title:  "Someone asked to be unblocked",
		Detail: detail,
	})
}
