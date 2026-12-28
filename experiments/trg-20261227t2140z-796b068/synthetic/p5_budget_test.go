package scheduling

import (
	trust "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"testing"
	"time"
)

// Compile with Go's -overlay. No edits to controller or scheduler sources.
func TestP5CandidateIntervals(t *testing.T) {
	for _, b := range []int{60, 120, 180} {
		for _, s := range []Strategy{PeriodicUniform, Adaptive} {
			tau, d := time.Duration(720/b)*time.Second, time.Duration(1080/b)*time.Second
			if s == Adaptive {
				tau = d
			}
			total := 0.0
			for _, c := range []trust.Criticality{trust.CriticalityHigh, trust.CriticalityMedium, trust.CriticalityLow} {
				got := NextDue(s, tau, c, 0, d)
				want := tau
				if s == Adaptive {
					if c == trust.CriticalityHigh {
						want = d / 2
					}
					if c == trust.CriticalityMedium {
						want = d * 2 / 3
					}
				}
				if got != want || got > tau {
					t.Fatalf("%v %v %v: got %v, want %v", b, s, c, got, want)
				}
				total += 4 * time.Minute.Seconds() / got.Seconds()
				t.Logf("target=%v strategy=%v criticality=%v interval=%v", b, s, c, got)
			}
			if total < float64(b)-1e-8 || total > float64(b)+1e-8 {
				t.Fatalf("target=%v sum=%v", b, total)
			}
		}
	}
}
