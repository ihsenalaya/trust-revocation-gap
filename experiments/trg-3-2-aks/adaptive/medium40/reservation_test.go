// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"testing"
	"time"
)

func TestAdaptive88IWorker(t *testing.T) {
	now := time.Unix(800, 0)
	p, e := ranked88(t, 120, true).Capped88(1)
	if e != nil {
		t.Fatal(e)
	}
	q := NewQueue(p, now)
	for i := range q.jobs {
		q.jobs[i].due = now.Add(time.Hour)
	}
	low, med := 8, 4
	q.jobs[low].due = now
	q.jobs[med].due = now.Add(10 * time.Millisecond)
	gate := now.Add(150 * time.Millisecond)
	eligible := gate.Add(-50 * time.Millisecond)
	q.Reserve88I(low, eligible)
	if q.Ready(now) != 0 || q.Wait(now) != 10*time.Millisecond {
		t.Fatal("reserved slot took worker")
	}
	if _, ok := q.Take(now); ok {
		t.Fatal("early release")
	}
	s, ok := q.Take(now.Add(10 * time.Millisecond))
	if !ok || s.Index != med || s.Ready != 1 {
		t.Fatal("medium was blocked")
	}
	end := now.Add(60 * time.Millisecond)
	q.Finish(med, end, false, p.Period(med))
	if q.Wait(end) != eligible.Sub(end) || q.Ready(eligible) != 1 {
		t.Fatal("lost low")
	}
	s, ok = q.Take(eligible)
	if !ok || s.Index != low || !s.Due.Equal(now) {
		t.Fatal("incorrect deadline")
	}
	c := q.Finish(low, gate, true, 0)
	if c.Delay != 250*time.Millisecond || q.Wait(gate) != c.Delay {
		t.Fatal("retry changed")
	}
	s, ok = q.Take(gate.Add(c.Delay))
	if !ok || s.Attempt != 2 || s.Index != low {
		t.Fatal("missing retry")
	}
	c = q.Finish(low, gate.Add(c.Delay), false, p.Period(low))
	q.Reserve88I(low, gate)
	if !q.jobs[low].eligible88I().Equal(c.Due) || c.Due.Sub(s.Due) != p.Period(low) {
		t.Fatal("early read")
	}
}
