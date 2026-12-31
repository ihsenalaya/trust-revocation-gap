// SPDX-License-Identifier: Apache-2.0
package fleet

import "time"

// TakeFair is enabled only after handoff. Keep the existing due times,
// monotonic clock, tie-break order and cooldown. Alternate when both lanes
// are eligible. No late retry can displace an entire fresh sweep, and no
// fresh backlog can hide a due retry for more than one normal dispatch.
func (q *Queue) TakeFair(now time.Time, retryLast bool) (Start, bool, int) {
	if now.Before(q.next) {
		return Start{}, false, 0
	}
	regular, retry, ready, dueRetry := -1, -1, 0, 0
	for j := 0; j < len(q.jobs); j++ {
		i := (q.cursor + j) % len(q.jobs)
		job := q.jobs[i]
		if job.busy || job.due.After(now) {
			continue
		}
		ready++
		candidate := &regular
		if job.failures > 0 {
			candidate = &retry
			dueRetry++
		}
		if *candidate < 0 || q.prefer(job, q.jobs[*candidate], now) {
			*candidate = i
		}
	}
	i := regular
	if i < 0 || (retry >= 0 && !retryLast) {
		i = retry
	}
	if i < 0 {
		return Start{}, false, 0
	}
	m := &q.jobs[i]
	m.busy = true
	m.start = now
	q.busy++
	q.next = now.Add(q.spacing)
	q.cursor = (i + 1) % len(q.jobs)
	return Start{Index: i, Due: m.due, Ready: ready, Attempt: m.failures + 1, Aged: now.Sub(m.due) >= q.maxAge}, true, dueRetry
}

func (q *Queue) RetryReady(now time.Time) int {
	n := 0
	for _, x := range q.jobs {
		if !x.busy && x.failures > 0 && !x.due.After(now) {
			n++
		}
	}
	return n
}
