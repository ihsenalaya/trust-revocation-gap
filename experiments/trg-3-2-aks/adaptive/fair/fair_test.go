// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"testing"
	"time"
)

func TestAdaptive88FRelease(t *testing.T) {
	for _, budget := range []int{120, 180} {
		raw := ranked88(t, budget, true)
		p, err := raw.Capped88(1)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(100, 0)
		q := NewQueue(p, now)
		baseline := NewQueue(raw, now)
		expected := [12]int{0, 0, 0, 0, 0, 1710, 3420, 5130}
		for i, job := range q.jobs {
			offset := time.Duration(0)
			if budget == 120 {
				offset = time.Duration(expected[i]) * time.Millisecond
			}
			if !baseline.jobs[i].due.Equal(now) || job.due.Sub(now) != offset || job.period != p.Period(i) {
				t.Fatal(i, job.due.Sub(now), offset)
			}
		}
		if budget == 120 {
			if q.Ready(now) != 9 || q.Ready(now.Add(1710*time.Millisecond-time.Nanosecond)) != 9 ||
				q.Ready(now.Add(1710*time.Millisecond)) != 10 {
				t.Fatal("early release")
			}
		}
	}
}

// Virtual queue only. Ensure staggering is applied once, not as a cooldown.
func TestAdaptive88FRequeue(t *testing.T) {
	p, err := ranked88(t, 120, true).Capped88(1)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(100, 0)
	q := NewQueue(p, start)
	now := start
	n := [12]int{}
	var last [12]time.Time
	for k := 0; k < 500; k++ {
		now = now.Add(q.Wait(now))
		s, ok := q.Take(now)
		if !ok || s.Due.After(now) {
			t.Fatal(k, s)
		}
		i := s.Index
		if n[i] > 0 && (now.Sub(last[i]) < p.Gap88D(i) || now.Sub(last[i]) > 9*time.Second) {
			t.Fatal("interval", i)
		}
		if n[i] == 0 && now.Sub(start) > 5500*time.Millisecond {
			t.Fatal("startup", i)
		}
		n[i]++
		last[i] = now
		c := q.Finish(i, now.Add(80*time.Millisecond), false, p.Period(i))
		if !c.Due.Equal(now.Add(p.Period(i))) {
			t.Fatal("shift repeated")
		}
		now = now.Add(80 * time.Millisecond)
	}
	for i, calls := range n {
		if calls < 25 {
			t.Fatal("starvation", i)
		}
	}
}
