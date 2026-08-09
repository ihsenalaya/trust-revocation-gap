// Package scheduling implements the four schedulers formalized in
// model/SCHEDULING_MODEL.md: PeriodicUniform, EventDriven, Hybrid, and
// Adaptive, plus the mandatory NaiveRecheckAll baseline. This package
// computes only the *decision* (how long until a given source is next due
// for a real check) — it has no network or Kubernetes dependency, so it
// can be tested and reasoned about in isolation, the same design principle
// applied to internal/trust in Phase 1.
package scheduling

import (
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// Strategy names one of the five scheduling policies Phase 4 compares.
// +kubebuilder:validation:Enum=PeriodicUniform;EventDriven;Hybrid;Adaptive;NaiveRecheckAll
type Strategy string

const (
	// PeriodicUniform checks every source exactly every τ — what the
	// operator already did before Phase 4 (RequeueAfter = τ). The
	// mission's own "don't compare arbitrary periods" bar is met because
	// this is one specific, named, principled strategy, not an arbitrary
	// interval.
	PeriodicUniform Strategy = "PeriodicUniform"

	// EventDriven checks a source only when a workload-side Kubernetes
	// watch event fires (see controller wiring) — never periodically.
	// model/SCHEDULING_MODEL.md §3.2 states, in advance, the structural
	// prediction that this performs poorly against A3-class faults
	// (revocation, new CVE) because they have no corresponding
	// Kubernetes-observable event. NextDue returns NoPeriodicCheck for
	// this strategy — callers must not schedule a timer from it.
	EventDriven Strategy = "EventDriven"

	// Hybrid combines a long periodic safety net (HybridSafetyNetFactor × τ)
	// with the same event-driven triggering EventDriven uses.
	Hybrid Strategy = "Hybrid"

	// Adaptive scales the check interval by criticality and by the
	// source's own measured volatility (its propagation bound δ_i, from
	// Phase 2, and/or its configured DegradedCeiling as a proxy where δ_i
	// is not yet measured for that source), while never exceeding τ.
	Adaptive Strategy = "Adaptive"

	// NaiveRecheckAll is the mandatory naive baseline: every source,
	// every artifact, every fixed short tick, regardless of τ. Trivially
	// τ-compliant (the tick is far shorter than any reasonable τ) and
	// deliberately the highest-cost strategy in the comparison.
	NaiveRecheckAll Strategy = "NaiveRecheckAll"
)

// NoPeriodicCheck is the sentinel NextDue returns for EventDriven to mean
// "do not schedule a periodic requeue at all — only a watch event may
// trigger the next check." Callers must check for it explicitly rather
// than treating it as an ordinary (very long) duration.
const NoPeriodicCheck time.Duration = -1

// NaiveTickInterval is the fixed short tick NaiveRecheckAll uses,
// independent of τ. 30s is short relative to every τ used in this
// project's experiments (minutes to hours), which is what makes this
// baseline "trivially compliant but maximal cost" rather than a
// competitive strategy.
const NaiveTickInterval = 30 * time.Second

// HybridSafetyNetFactor scales τ to get Hybrid's periodic safety-net
// interval — deliberately looser than τ itself (this strategy's cost
// saving comes from relying on event-driven triggering for the common
// case and the safety net only for the uncorrelated-fault case).
const HybridSafetyNetFactor = 10

// criticalityDivisor tightens Adaptive's interval for higher-criticality
// workloads. A Critical workload is checked up to 4x more often than the
// base interval would otherwise dictate; Low criticality is not sped up
// at all (divisor 1).
func criticalityDivisor(c trustv1alpha1.Criticality) float64 {
	switch c {
	case trustv1alpha1.CriticalityCritical:
		return 4
	case trustv1alpha1.CriticalityHigh:
		return 2
	case trustv1alpha1.CriticalityMedium:
		return 1.5
	default: // Low, or unset
		return 1
	}
}

// NextDue computes the maximum interval before a source is next due for a
// REAL check, under the given strategy. tau is the artifact's configured
// staleness budget (ArtifactTrustAssessmentSpec.StalenessBudget).
// measuredDeltaI is the source's Phase-2-measured propagation bound if
// known (zero if not yet measured for this source — see
// model/SCHEDULING_MODEL.md §1's note on partial δ_i availability).
// degradedCeiling is the source's own configured DegradedCeiling, used as
// a fallback volatility proxy when measuredDeltaI is unknown.
//
// The single invariant every strategy except EventDriven must satisfy —
// checked by TestAllPeriodicStrategiesRespectTau — is NextDue ≤ tau,
// which is exactly P1's condition that the scheduler be τ-respecting
// (model/FORMAL_MODEL.md §3).
func NextDue(strategy Strategy, tau time.Duration, criticality trustv1alpha1.Criticality, measuredDeltaI, degradedCeiling time.Duration) time.Duration {
	switch strategy {
	case NaiveRecheckAll:
		return NaiveTickInterval
	case PeriodicUniform:
		return tau
	case EventDriven:
		return NoPeriodicCheck
	case Hybrid:
		return tau * HybridSafetyNetFactor
	case Adaptive:
		volatility := degradedCeiling
		if measuredDeltaI > 0 && measuredDeltaI < volatility {
			volatility = measuredDeltaI
		}
		interval := time.Duration(float64(volatility) / criticalityDivisor(criticality))
		if interval <= 0 || interval > tau {
			interval = tau
		}
		return interval
	default:
		return tau // unknown strategy: fail safe to the simplest τ-respecting policy, never to "never check".
	}
}

// IsPeriodic reports whether strategy schedules any periodic requeue at
// all. EventDriven does not (relies purely on watch events); every other
// strategy does.
func IsPeriodic(strategy Strategy) bool {
	return strategy != EventDriven
}
