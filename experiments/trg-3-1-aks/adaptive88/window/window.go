// SPDX-License-Identifier: Apache-2.0
package controller

import "time"

type window88Start struct{}

// The HC queue interprets RequeueAfter relative to dispatch. The reconciler
// checks eligibility later, after reading the ATA. If it found a cache hit
// with less than 1s left, preserve that future deadline, not a 1s cooldown.
// The queue never releases a task before Finish. Keep the existing floor
// for overdue, invalid or unanchored times, and never alter retry backoff.
func window88Delay(dispatch, checked, due time.Time, fallback time.Duration) time.Duration {
	left := due.Sub(checked)
	if dispatch.IsZero() || checked.Before(dispatch) || left <= 0 ||
		left >= time.Second || fallback != time.Second {
		return fallback
	}
	// checked and dispatch use Go's monotonic clock in the current process.
	// due may come from a serialized timestamp without monotonic data.
	elapsed := checked.Sub(dispatch)
	if elapsed >= 10*time.Second {
		return fallback // outside the reconciliation timeout
	}
	return elapsed + left
}
