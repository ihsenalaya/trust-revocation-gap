// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"strings"
	"testing"
	"time"
)

func planC(t *testing.T, b int) Plan {
	p := ranked88(t, b, true)
	r := "r35"
	if b == 180 {
		r = "r36"
	}
	for i := range p.Targets {
		p.Targets[i].Assessment = strings.Replace(p.Targets[i].Assessment, "r05", r, 1)
	}
	if !p.Deadline88C() {
		t.Fatal("not eligible")
	}
	return p
}

func TestAdaptive88Calendar(t *testing.T) {
	for _, b := range []int{120, 180} {
		p := planC(t, b)
		d := tick88C(p)
		at := time.Unix(100, 0)
		q := NewQueue(p, at)
		prev := [12]time.Time{}
		count := [12]int{}
		lo, hi := [3]int{100, 100, 100}, [3]int{}
		for j := 0; j < 224; j++ {
			if q.Wait(at) != d {
				t.Fatal("scheduled start", j, q.Wait(at))
			}
			at = at.Add(d)
			if _, ok := q.Take(at.Add(-time.Nanosecond)); ok {
				t.Fatal("early")
			}
			x, ok := q.Take(at)
			if !ok {
				t.Fatal("missing", j)
			}
			if _, ok := q.Take(at); ok {
				t.Fatal("burst")
			}
			i := x.Index
			count[i]++
			if !prev[i].IsZero() {
				slots := int(at.Sub(prev[i]) / d)
				lo[i/4] = min(lo[i/4], slots)
				hi[i/4] = max(hi[i/4], slots)
				if at.Sub(prev[i])+time.Second > time.Duration(p.Tau)*time.Second {
					t.Fatal("edge")
				}
				if at.Sub(prev[i]) < p.Period(i)+d {
					t.Fatal("cache risk")
				}
			}
			prev[i] = at
			q.Finish(i, at.Add(30*time.Millisecond), false, p.Period(i))
		}
		for i, s := range count {
			if s != []int{22, 18, 16}[i/4] {
				t.Fatal(i, s)
			}
		}
		if lo != [3]int{9, 11, 14} || hi != [3]int{11, 14, 14} {
			t.Fatal(lo, hi)
		}
		if d*time.Duration(b) < time.Minute {
			t.Fatal("cap")
		}
		t.Log(b, "starts", count, "slot ranges", lo, hi)
	}
}

func TestAdaptive88CalendarLate(t *testing.T) {
	for _, b := range []int{120, 180} {
		p := planC(t, b)
		d := tick88C(p)
		at := time.Unix(100, 0)
		q := NewQueue(p, at)
		at = at.Add(5 * d)
		i, ok := q.Take(at)
		if !ok {
			t.Fatal("late did not start")
		}
		q.Finish(i.Index, at.Add(time.Millisecond), true, 0)
		if q.Wait(at) != d {
			t.Fatal("debt")
		}
		if p.Deadline88C() == false || ranked88(t, b, true).Deadline88C() {
			t.Fatal("scope")
		}
		p.Targets[1].Class = p.Targets[11].Class
		if p.Deadline88C() {
			t.Fatal("shape")
		}
	}
}
