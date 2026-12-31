// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"math/big"
	"testing"
	"time"
)

// Queue checks use virtual time, not measured latencies or a cluster.
func TestAdaptive88EPeriods(t *testing.T) {
	for _, budget := range []int{120, 180} {
		p, e := ranked88(t, budget, true).Capped88(1)
		if e != nil {
			t.Fatal(e)
		}
		old, newer, minGap := [3]int{4550, 6750, 8750}, [3]int{4550, 6840, 8610}, [3]int{4510, 6700, 8600}
		if budget == 180 {
			old, newer, minGap = [3]int{3050, 4350, 5750}, [3]int{3050, 4460, 5570}, [3]int{3010, 4300, 5560}
		}
		delta := new(big.Rat)
		for i := range p.Targets {
			k := i / 4
			if p.Period(i) != time.Duration(newer[k])*time.Millisecond || p.Gap88D(i) != time.Duration(minGap[k])*time.Millisecond {
				t.Fatal(budget, i, p.Period(i), p.Gap88D(i))
			}
			delta.Add(delta, big.NewRat(60000, int64(newer[k])))
			delta.Sub(delta, big.NewRat(60000, int64(old[k])))
		}
		if delta.Sign() > 0 {
			t.Fatal("mean rate increased", delta)
		}
	}
}

func TestAdaptive88EAdmission(t *testing.T) {
	raw := ranked88(t, 180, true)
	p, e := raw.Capped88(1)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(100, 0)
	q := NewQueue(p, now)
	if !q.advance88 || NewQueue(raw, now).advance88 {
		t.Fatal("scope")
	}
	for i := 0; i < 12; i++ {
		s, ok := q.Take(now)
		if !ok || s.Index != i {
			t.Fatal("startup", i, s)
		}
		q.Finish(i, now, i == 8, 0)
	}
	if q.Wait(now) != 250*time.Millisecond {
		t.Fatal("backoff")
	}
	if _, ok := q.Take(now.Add(249 * time.Millisecond)); ok {
		t.Fatal("premature retry")
	}
	later := now.Add(250 * time.Millisecond)
	s, ok := q.Take(later)
	if !ok || s.Index != 8 || s.Attempt != 2 {
		t.Fatal("no retry")
	}
	q.Finish(8, later, false, 0)
	for i := 0; i < 12; i++ {
		q.jobs[i].due = later.Add(time.Minute)
	}
	q.jobs[0].start = later.Add(-3400 * time.Millisecond)
	q.jobs[0].due = later.Add(-350 * time.Millisecond)
	q.jobs[8].start = later.Add(-5580 * time.Millisecond)
	q.jobs[8].due = later.Add(-10 * time.Millisecond)
	baseline := *q
	baseline.jobs = append([]task{}, q.jobs...)
	baseline.advance88 = false
	other, _ := baseline.Take(later)
	if other.Index != 0 {
		t.Fatal("no competition", other)
	}
	chosen, ok := q.Take(later)
	if !ok || chosen.Index != 8 || chosen.Ready != 2 {
		t.Fatal("freshness inversion", chosen)
	}
	next, ok := q.Take(later)
	if !ok || next.Index != 0 {
		t.Fatal("busy or dropped job", next)
	}
}

func TestAdaptive88EPressure(t *testing.T) {
	for _, budget := range []int{120, 180} {
		p, e := ranked88(t, budget, true).Capped88(1)
		if e != nil {
			t.Fatal(e)
		}
		for _, service := range []time.Duration{80 * time.Millisecond, 200 * time.Millisecond, time.Second} {
			start := time.Unix(100, 0)
			q := NewQueue(p, start)
			now := start
			last := [12]time.Time{}
			late := 0
			counts := [12]int{}
			for step := 0; step < 960; step++ {
				now = now.Add(q.Wait(now))
				j, ok := q.Take(now)
				if !ok || j.Due.After(now) {
					t.Fatal("eligibility", step)
				}
				i := j.Index
				if !last[i].IsZero() {
					gap := now.Sub(last[i])
					if gap < p.Gap88D(i) {
						t.Fatal("slot cap", gap)
					}
					if gap > time.Duration(p.Tau)*time.Second {
						late++
					}
				}
				last[i] = now
				counts[i]++
				now = now.Add(service)
				q.Finish(i, now, false, p.Period(i))
			}
			for _, n := range counts {
				if n < 40 {
					t.Fatal("starvation", counts)
				}
			}
			if (service == time.Second) != (late > 0) {
				t.Fatal("overload", budget, service, late)
			}
		}
	}
}
