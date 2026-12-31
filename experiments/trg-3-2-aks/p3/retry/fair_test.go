// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"testing"
	"time"
)

func TestP3FairKeepsDueAndBound(t *testing.T) {
	now := time.Unix(100, 0)
	q := &Queue{jobs: make([]task, 80), maxAge: 6 * time.Second}
	for i := range q.jobs {
		q.jobs[i] = task{due: now.Add(-40 * time.Second), period: 3 * time.Second}
	}
	q.jobs[27].due = now.Add(time.Millisecond)
	q.jobs[27].failures = 1
	a, ok, n := q.TakeFair(now, false)
	if a.Index != 0 || !ok || n != 0 || q.Busy() != 1 {
		t.Fatal("premature retry")
	}
	q.Finish(a.Index, now, false, 0)
	now = now.Add(time.Millisecond)
	for count := 2; count <= 4; count++ {
		s, ok, n := q.TakeFair(now, false)
		if !ok || s.Index != 27 || s.Attempt != count || n != 1 || s.Due != now || q.RetryReady(now) != 0 {
			t.Fatal("delayed retry", s)
		}
		c := q.Finish(s.Index, now, true, 0)
		if count == 4 {
			if !c.Exhausted || c.Delay != 15*time.Second || q.RetryReady(c.Due) != 0 {
				t.Fatal("cooldown")
			}
			break
		}
		if c.Delay != (250*time.Millisecond)<<uint(count-1) {
			t.Fatal(c)
		}
		now = c.Due
		s, ok, n = q.TakeFair(now, true)
		if !ok || n != 1 || s.Index == 27 || s.Attempt != 1 {
			t.Fatal("normal starved")
		}
		q.Finish(s.Index, now, false, 0)
	}
}
