package service

import "context"

// eachTenant runs a sweep for every organisation.
//
// Each background job used to resolve one configured tenant and work on
// that alone. The name of it, "default", is the organisation the
// installation starts as, so with one organisation nothing was wrong
// and nothing could be seen to be wrong. The second organisation got no
// alerts, no health checks and no attack-rate warnings, and its screens
// looked calm rather than broken.
//
// A failure on one organisation must not end the sweep for the others:
// the whole point is that they are independent.
func (s *Service) eachTenant(ctx context.Context, what string, fn func(context.Context, int64)) {
	ids, err := s.Store.TenantIDs(ctx)
	if err != nil {
		// Said, not swallowed. Returning quietly here stops this job for
		// the entire installation and the only symptom is a thinner
		// history, which reads as a quiet period.
		s.logf("%s: could not list organisations, so none were handled: %v", what, err)
		return
	}
	if len(ids) == 0 {
		s.logf("%s: there are no organisations", what)
		return
	}
	for _, tid := range ids {
		if ctx.Err() != nil {
			return
		}
		fn(ctx, tid)
	}
}
