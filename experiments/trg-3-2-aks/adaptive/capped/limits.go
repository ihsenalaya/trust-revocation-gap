// SPDX-License-Identifier: Apache-2.0
package fleet

import (
	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"time"
)

// Capped88 returns a new in-memory policy for the 12 individually named
// slots of one HC replay. It cannot be enabled by an untrusted JSON field.
func (p Plan) Capped88(workers int) (Plan, error) {
	if workers != 1 || len(p.Targets) != 12 || p.Digest == "" || p.Action != "audit" ||
		p.Mode != Native || p.Strategy != "Adaptive" || (p.Budget != 120 && p.Budget != 180) ||
		p.Tau != 1080/p.Budget {
		return Plan{}, ErrPlan
	}
	seen := map[string]bool{}
	for i, t := range p.Targets {
		if t.Namespace != "trg31-hc-a" || t.HCRank() == "" || t.HCRank() != p.Targets[0].HCRank() ||
			seen[t.Workload] {
			return Plan{}, ErrPlan
		}
		seen[t.Workload] = true
		if _, g := p.cadence88D(i); g == 0 {
			return Plan{}, ErrPlan
		}
	}
	p.capped88 = true
	return p, nil
}

// Eligibility cadence and hard minimum between successive source reads per
// slot. Keep τ unmodified. At most ceil(width/minimum) arrivals per slot.
func (p Plan) cadence88D(i int) (time.Duration, time.Duration) {
	var period, gap int
	switch p.Targets[i].Class {
	case v.CriticalityHigh:
		if p.Budget == 180 {
			period, gap = 3050, 3010
		} else {
			period, gap = 4550, 4510
		}
	case v.CriticalityMedium:
		if p.Budget == 180 {
			period, gap = 4350, 4300
		} else {
			period, gap = 6750, 6700
		}
	case v.CriticalityLow:
		if p.Budget == 180 {
			period, gap = 5750, 5560
		} else {
			period, gap = 8750, 8600
		}
	}
	return time.Duration(period) * time.Millisecond, time.Duration(gap) * time.Millisecond
}
func (p Plan) Gap88D(i int) time.Duration {
	if !p.capped88 {
		return 0
	}
	_, gap := p.cadence88D(i)
	return gap
}
