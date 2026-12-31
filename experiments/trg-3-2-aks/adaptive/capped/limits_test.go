// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAdaptive88DCeilings(t *testing.T) {
	for _, budget := range []int{120, 180} {
		original := ranked88(t, budget, true)
		p, err := original.Capped88(1)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(p)
		if back, e := Parse(raw); e != nil || back.capped88 {
			t.Fatal("wire drift")
		}
		for _, w := range []int{60, 72} {
			max := 0
			mean := 0.0
			for i := range p.Targets {
				d, g := p.Period(i), p.Gap88D(i)
				if d != p.Adaptive88Interval(i) || g <= 0 || g >= d || d >= time.Duration(p.Tau)*time.Second || original.Gap88D(i) != 0 {
					t.Fatal(i, d, g)
				}
				width := time.Duration(w) * time.Second
				max += int((width + g - 1) / g)
				mean += float64(width) / float64(d)
			}
			if max != w*budget/60 || mean >= float64(max)-1 {
				t.Fatal(w, budget, max, mean)
			}
			t.Logf("budget %d, window %ds, ceiling %d, asymptotic %.4f", budget, w, max, mean)
		}
		for _, n := range []int{0, 2, 4, 8} {
			if _, e := original.Capped88(n); e == nil {
				t.Fatal("wrong concurrency")
			}
		}
		if _, e := ranked88(t, budget, false).Capped88(1); e == nil {
			t.Fatal("Uniform")
		}
		original.Targets[11] = original.Targets[10]
		if _, e := original.Capped88(1); e == nil {
			t.Fatal("duplicate")
		}
	}
}
