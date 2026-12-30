// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"sort"
	"testing"
	"time"
)

func TestAdaptive88Saturation(t *testing.T) {
	for _, budget := range []int{120, 180} {
		p, err := hcParse(hcTestPlan("trg31-hc-a", "r31", budget))
		must31(t, err)
		gap, enabled := sourceGap88(p)
		if !enabled || gap*time.Duration(budget) < time.Minute ||
			(gap-1)*time.Duration(budget) >= time.Minute || p.Gap() != 0 {
			t.Fatal("bad cap", gap)
		}
		if p.Period(11) != time.Duration(p.Tau)*time.Second-250*time.Millisecond {
			t.Fatal("A88B period changed")
		}
		b := paced(gap)
		ctx, cancel := context.WithTimeout(bg31, 5*time.Second)
		values := make(chan time.Time, 4)
		for i := 0; i < 4; i++ {
			go func() {
				a, e := b.admit(ctx)
				if e != nil { t.Error(e) }
				values <- a
			}()
		}
		x := []time.Time{<-values, <-values, <-values, <-values}
		cancel()
		sort.Slice(x, func(i,j int) bool { return x[i].Before(x[j]) })
		last := b.epoch
		for _, y := range x {
			if y.Sub(last) < gap { t.Fatal("tokens burst") }
			last = y
		}
		if _, e := b.admit(ctx); e == nil { t.Fatal("cancelled grant") }
		u, err := hcParse(hcTestPlan("trg31-hc-u", "r31", budget))
		must31(t, err)
		if d, study := sourceGap88(u); study || d != 0 { t.Fatal("foreign policy") }
	}
}
