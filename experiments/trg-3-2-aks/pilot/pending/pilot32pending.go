//go:build linux

package main

import (
	"context"
	"time"
)

// Only a scheduling hint. Never cache an answer, a token or a grant here.
// Only the single-threaded agent service loop can access the hint.
type pendingHint32 struct {
	single bool
	until  uint64
}

func (h *pendingHint32) afterDeny(old, next lease, r response, err error) {
	if h.single && err == nil && next.Generation > old.Generation &&
		next.Grant == 0 && next.Pending == 1 && r.Data["state"] == "TRUSTED" {
		h.until = next.Deadline
	}
}

const (
	pendingWait32 = 125 * time.Millisecond
	minCheck32    = 250 * time.Millisecond
	tickGuard32   = 25 * time.Millisecond
)

// Never queue another retry, spin on a pending decision, or change regular
// cadence. A late start or insufficient budget skips the optional cycle.
// The monotone timeout limits I/O. It never supplies the security deadline.
func (h pendingHint32) recheck(ctx context.Context, tick time.Time,
	boot func() uint64, cycle func(context.Context) error) error {
	if !h.single || h.until == 0 || ctx.Err() != nil {
		return nil
	}
	limit := tick.Add(-tickGuard32)
	if d, ok := ctx.Deadline(); ok && d.Before(limit) {
		limit = d
	}
	budget := func() time.Duration {
		left := time.Until(limit)
		at := boot()
		if left <= 0 || at == 0 || at >= h.until || h.until-at > uint64(maxTTL) {
			return 0
		}
		return min(left, time.Duration(h.until-at))
	}
	if budget() < pendingWait32+minCheck32 {
		return nil
	}
	wait := time.NewTimer(pendingWait32)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-wait.C:
	}
	start := time.Now()
	left := budget()
	if ctx.Err() != nil || left < minCheck32 {
		return nil
	}
	call, cancel := context.WithDeadline(ctx, start.Add(left))
	defer cancel()
	if call.Err() != nil {
		return nil
	}
	// Invoke the entire original list, identity, journal, state, link,
	// map readback and signed receipt path synchronously. No direct grant.
	return cycle(call)
}
