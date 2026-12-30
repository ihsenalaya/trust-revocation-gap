// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

func ranked88(t *testing.T, budget int, adaptive bool) Plan {
	t.Helper()
	p := testPlan(12)
	p.Budget = budget
	p.Tau = 720 / budget
	ns := "trg31-hc-u"
	if adaptive {
		p.Strategy = "Adaptive"
		p.Tau = 1080 / budget
		ns = "trg31-hc-a"
	}
	for i := range p.Targets {
		x := &p.Targets[i]
		x.Class = []v.Criticality{v.CriticalityHigh, v.CriticalityMedium, v.CriticalityLow}[i/4]
		slot := fmt.Sprintf("%s-%d", strings.ToLower(string(x.Class)), i%4+1)
		x.Assessment = "p5-r05-" + slot
		x.Workload = "p5-" + slot
		x.Namespace = ns
		x.Degraded = 1080 / budget
	}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	accepted, e := Parse(raw)
	if e != nil {
		t.Fatal(e)
	}
	return accepted
}

func TestAdaptive88PeriodsAndRate(t *testing.T) {
	for _, budget := range []int{120, 180} {
		p := ranked88(t, budget, true)
		uniform := ranked88(t, budget, false)
		h, m, l := p.Period(0), p.Period(4), p.Period(8)
		tau := time.Duration(p.Tau) * time.Second
		if h != tau/2 || m <= 2*tau/3 || m >= l || l != tau-250*time.Millisecond {
			t.Fatal(h, m, l)
		}
		sum := new(big.Rat)
		for i := range p.Targets {
			if p.Period(i) != []time.Duration{h, m, l}[i/4] {
				t.Fatal("unequal treatment")
			}
			sum.Add(sum, big.NewRat(int64(time.Minute), int64(p.Period(i))))
			if uniform.Period(i) != time.Duration(720/budget)*time.Second || uniform.Adaptive88Interval(i) != 0 {
				t.Fatal("baseline drift")
			}
		}
		limit := big.NewRat(int64(budget), 1)
		if sum.Cmp(limit) > 0 || new(big.Rat).Sub(limit, sum).Cmp(big.NewRat(1, 1e6)) > 0 {
			t.Fatal(sum)
		}
		t.Logf("budget=%d H=%v M=%v L=%v nominal=%s", budget, h, m, l, sum.FloatString(12))
		for _, field := range []string{"mode", "scope", "size", "budget", "action"} {
			q := ranked88(t, budget, true)
			switch field {
			case "mode":
				q.Mode = Controlled
			case "scope":
				q.Targets[8].Namespace = "trg31-other"
			case "size":
				q.Targets = q.Targets[:10]
			case "budget":
				q.Budget = 0
			case "action":
				q.Action = "evict"
			}
			if q.Adaptive88Interval(8) != 0 {
				t.Fatal(field)
			}
		}
	}
}

// Exercise the actual queue with a deterministic clock. These are software
// counterexamples and regression tests, never network or deployment evidence.
func TestAdaptive88Queue(t *testing.T) {
	for _, budget := range []int{120, 180} {
		p := ranked88(t, budget, true)
		for _, work := range []time.Duration{80 * time.Millisecond, time.Second} {
			for _, variant := range []bool{false, true} {

				begin := time.Unix(100, 0)
				now := begin
				q := NewQueue(p, now)
				if !variant {
					q.protectOverdue = false
				}
				last := [12]time.Time{}
				count := [12]int{}
				loLate, loGaps := 0, 0
				var loMax time.Duration
				// A single worker, 12 simultaneous initial requests, 1 ms timer overshoot.
				// 12 minutes cover repeated collisions. Forced overload is a negative control.
				for step := 0; now.Sub(begin) < 12*time.Minute; step++ {
					if step >= 3000 {
						t.Fatal("unexpected catch-up")
					}
					if d := q.Wait(now); d > 0 {
						now = now.Add(d + time.Millisecond)
					}
					s, ok := q.Take(now)
					if !ok || s.Due.After(now) {
						t.Fatal("early or absent dispatch")
					}
					i := s.Index
					count[i]++
					if i >= 8 && !last[i].IsZero() {
						gap := now.Sub(last[i])
						if gap > time.Duration(p.Tau)*time.Second {
							loLate++
						}
						loMax = max(loMax, gap)
						loGaps++
					}
					last[i] = now
					period := p.Period(i)
					if !variant {
						period = time.Duration(p.Tau) * time.Second / 6 * []time.Duration{3, 4, 6}[i/4]
					}
					c := q.Finish(i, now.Add(work), false, period)
					if c.Due != now.Add(period) {
						t.Fatal("deadline drift")
					}
					now = now.Add(work)
				}
				for i, n := range count {
					if (variant || work < time.Second) && n < 50 {
						t.Fatal("starvation", i, n)
					}
				}
				if variant && work == time.Second && loMax != 12*time.Second {
					t.Fatal("overload rotation", loMax)
				}
				if variant && work < time.Second && loLate != 0 {
					t.Fatal("deadline margin", loLate)
				}
				if work == time.Second && loLate == 0 {
					t.Fatal("overload masked")
				}
				if work < time.Second && !(count[0] > count[4] && count[4] > count[8]) {
					t.Fatal("priority inversion", count)
				}
				t.Logf("variant=%v budget=%d work=%s low_late=%d/%d low_max=%s dispatches=%v", variant, budget, work, loLate, loGaps, loMax, count)
			}
		}
	}
}

func TestAdaptive88Retry(t *testing.T) {
	p := ranked88(t, 180, true)
	now := time.Unix(100, 0)
	q := NewQueue(p, now)
	for i := 0; i < 12; i++ {
		s, ok := q.Take(now)
		if !ok || s.Index != i {
			t.Fatal("wrong ordering")
		}
		q.Finish(i, now, i == 8, p.Period(i))
	}
	if q.Wait(now) != 250*time.Millisecond {
		t.Fatal("backoff changed")
	}
	now = now.Add(q.Wait(now))
	s, ok := q.Take(now)
	if !ok || s.Index != 8 || s.Attempt != 2 {
		t.Fatal("lost retry")
	}
	q.Finish(8, now.Add(100*time.Millisecond), false, p.Period(8))
	if q.jobs[8].due != now.Add(5750*time.Millisecond) {
		t.Fatal("retry anchor")
	}
}
