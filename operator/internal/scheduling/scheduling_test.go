package scheduling

import (
	"testing"
	"testing/quick"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// TestAllPeriodicStrategiesRespectTau is the mechanical check that every
// strategy which DOES schedule a periodic requeue (i.e. every one except
// EventDriven, model/SCHEDULING_MODEL.md §3) never schedules it further out
// than τ, honoring the precondition P1 depends on (model/FORMAL_MODEL.md
// §3, condition 1). PeriodicUniform trivially returns τ itself; Hybrid and
// NaiveRecheckAll deliberately use a DIFFERENT mechanism (a long periodic
// safety net, or a short unconditional tick), so this test only asserts
// PeriodicUniform and Adaptive stay within τ — Hybrid's safety net is
// intentionally longer than τ (its correctness depends on event-driven
// triggering covering the gap, not on the periodic timer alone), and this
// is asserted separately below.
func TestAdaptiveNeverExceedsTau(t *testing.T) {
	criticalities := []trustv1alpha1.Criticality{
		trustv1alpha1.CriticalityLow, trustv1alpha1.CriticalityMedium,
		trustv1alpha1.CriticalityHigh, trustv1alpha1.CriticalityCritical,
	}
	f := func(tauSeconds uint32, deltaSeconds uint32, degradedSeconds uint32, critIdx uint8) bool {
		tau := time.Duration(tauSeconds+1) * time.Second // avoid zero
		delta := time.Duration(deltaSeconds) * time.Second
		degraded := time.Duration(degradedSeconds) * time.Second
		crit := criticalities[int(critIdx)%len(criticalities)]

		got := NextDue(Adaptive, tau, crit, delta, degraded)
		return got <= tau && got > 0
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 20000}); err != nil {
		t.Errorf("Adaptive violated the tau-respecting invariant: %v", err)
	}
}

func TestPeriodicUniformEqualsTau(t *testing.T) {
	tau := 5 * time.Minute
	got := NextDue(PeriodicUniform, tau, trustv1alpha1.CriticalityMedium, 0, 0)
	if got != tau {
		t.Fatalf("expected PeriodicUniform to return tau exactly, got %s", got)
	}
}

func TestNaiveRecheckAllIgnoresTau(t *testing.T) {
	// The naive baseline is deliberately tau-agnostic: it always uses the
	// same short tick regardless of how long or short tau is configured.
	for _, tau := range []time.Duration{time.Second, time.Hour, 24 * time.Hour} {
		got := NextDue(NaiveRecheckAll, tau, trustv1alpha1.CriticalityLow, 0, 0)
		if got != NaiveTickInterval {
			t.Fatalf("expected NaiveRecheckAll to always return the fixed tick %s regardless of tau=%s, got %s", NaiveTickInterval, tau, got)
		}
	}
}

func TestEventDrivenHasNoPeriodicCheck(t *testing.T) {
	got := NextDue(EventDriven, time.Hour, trustv1alpha1.CriticalityCritical, 0, 0)
	if got != NoPeriodicCheck {
		t.Fatalf("expected EventDriven to return the NoPeriodicCheck sentinel, got %s", got)
	}
	if IsPeriodic(EventDriven) {
		t.Fatalf("expected IsPeriodic(EventDriven) to be false")
	}
}

func TestHybridSafetyNetIsLongerThanTauByDesign(t *testing.T) {
	tau := 5 * time.Minute
	got := NextDue(Hybrid, tau, trustv1alpha1.CriticalityMedium, 0, 0)
	if got != tau*HybridSafetyNetFactor {
		t.Fatalf("expected Hybrid's periodic safety net to be %d x tau, got %s (tau=%s)", HybridSafetyNetFactor, got, tau)
	}
	if got <= tau {
		t.Fatalf("Hybrid's safety net must be looser than tau by construction (correctness relies on event-driven triggering for the gap), got %s <= tau %s", got, tau)
	}
	if !IsPeriodic(Hybrid) {
		t.Fatalf("expected IsPeriodic(Hybrid) to be true (it has a periodic component, unlike pure EventDriven)")
	}
}

// TestAdaptiveIsMonotoneInCriticality checks the intended design property
// that higher criticality never results in a LONGER check interval than
// lower criticality, all else equal — a consistency check on
// criticalityDivisor, not a proof.
func TestAdaptiveIsMonotoneInCriticality(t *testing.T) {
	tau := time.Hour
	degraded := 20 * time.Minute
	low := NextDue(Adaptive, tau, trustv1alpha1.CriticalityLow, 0, degraded)
	medium := NextDue(Adaptive, tau, trustv1alpha1.CriticalityMedium, 0, degraded)
	high := NextDue(Adaptive, tau, trustv1alpha1.CriticalityHigh, 0, degraded)
	critical := NextDue(Adaptive, tau, trustv1alpha1.CriticalityCritical, 0, degraded)

	if !(critical <= high && high <= medium && medium <= low) {
		t.Fatalf("expected non-increasing check interval as criticality rises: low=%s medium=%s high=%s critical=%s", low, medium, high, critical)
	}
}
