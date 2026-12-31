//go:build linux

package main

import (
	"context"
	"time"
)

// This flag schedules work only after a complete, signed and published deny.
// It never stores a credential, decision, identity or generation.
func eligible21(single bool, l lease, reason string, err error) bool {
	return single && err == nil && l.Generation != 0 && l.Grant == 0 && l.Pending == 0 &&
		(reason == "denied" || reason == "decision_rejected")
}

// One extra complete observation, initially at UTC phase 125ms. Use the same
// monotonic anchor as Renewal3. The next regular cycle remains due at 650ms.
const wakeLead21 = 525 * time.Millisecond

func wake21(ctx context.Context, tick time.Time, denied bool, cycle func(context.Context) error) error {
	if !denied || ctx.Err() != nil {
		return nil
	}
	start := tick.Add(-wakeLead21)
	limit := tick.Add(-tickGuard32)
	if d, ok := ctx.Deadline(); ok && d.Before(limit) {
		limit = d
	}
	if left := time.Until(start); left > 0 {
		if limit.Sub(start) < minCheck32 {
			return nil
		}
		timer := time.NewTimer(left)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
	}
	if ctx.Err() != nil || time.Until(limit) < minCheck32 {
		return nil
	}
	call, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	if call.Err() != nil {
		return nil
	}
	// The full synchronous cycle re-reads every dependency. No data from
	// the failed or withdrawn decision is eligible to grant permission.
	return cycle(call)
}
