package service

import (
	"context"
	"fmt"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
	"log/slog"
	"time"
)

// ArmTrial marks a just-applied revision as on trial.
//
// Refused when there is nothing to go back to: a trial that cannot
// roll back is an ordinary apply wearing a safety label, which is
// worse than no safety at all.
func (s *Service) ArmTrial(ctx context.Context, tenant, rev int64, seconds int) error {
	if seconds < 10 || seconds > 3600 {
		return fmt.Errorf("a trial runs for 10 to 3600 seconds, not %d", seconds)
	}
	prev, _ := s.Store.LastLiveBefore(ctx, tenant, rev)
	if prev == nil {
		return fmt.Errorf(
			"there is no earlier live revision to roll back to, so this cannot be " +
				"a trial — apply it normally, or take a backup first")
	}
	return s.Store.TrialArm(ctx, tenant, rev, prev, seconds)
}

// KeepTrial confirms the change and disarms the rollback.
func (s *Service) KeepTrial(ctx context.Context, tenant int64) error {
	return s.Store.TrialClear(ctx, tenant)
}

// RollBackTo re-activates an earlier revision on every node.
//
// The bundle is already on each proxy — that is what makes this fast
// and what makes it work when the panel has just locked itself out of
// something. Nothing is re-rendered and nothing is re-staged.
// RollBackTo re-activates an earlier revision on every proxy.
//
// `from` is the revision being abandoned. Without it only the target
// was marked live and the abandoned one kept its own "live" state,
// so the revisions list showed several live at once and none of them
// said which the fleet was actually running.
func (s *Service) RollBackTo(ctx context.Context, tenant, rev, from int64) error {
	nodes, err := s.Store.Nodes(ctx, tenant)
	if err != nil {
		return err
	}
	var failed []string
	for _, n := range nodes {
		c := nodeclient.New(n.AgentURL)
		if _, err := c.Activate(ctx, rev); err != nil {
			failed = append(failed, n.Name+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("rolled back with failures: %v", failed)
	}
	if from > 0 && from != rev {
		_ = s.Store.SetRevisionState(ctx, from, "rolled_back")
	}
	_ = s.Store.MarkLive(ctx, tenant, rev)
	return nil
}

// TrialLoop puts back anything whose trial ran out.
//
// Every few seconds rather than hourly: the whole point is a short
// window, and a rollback that arrives a minute late has already let
// the outage it exists to prevent run its course.
func (s *Service) TrialLoop(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			due, err := s.Store.TrialsDue(ctx)
			if err != nil || len(due) == 0 {
				continue
			}
			for tid, tr := range due {
				if tr.PreviousID == nil {
					_ = s.Store.TrialClear(ctx, tid)
					continue
				}
				slog.Warn("trial expired; rolling back",
					"tenant", tid, "from", tr.RevisionID, "to", *tr.PreviousID)
				if err := s.RollBackTo(ctx, tid, *tr.PreviousID, tr.RevisionID); err != nil {
					slog.Error("trial rollback failed", "tenant", tid, "err", err)
				}
				_ = s.Store.TrialClear(ctx, tid)
			}
		}
	}
}
