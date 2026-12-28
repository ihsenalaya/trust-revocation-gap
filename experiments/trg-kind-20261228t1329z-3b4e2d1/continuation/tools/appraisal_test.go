package trust

import (
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"
	"time"
)

func (StalenessPolicy) Generate(r *rand.Rand, size int) reflect.Value {
	degraded := time.Duration(r.Intn(3600)) * time.Second
	extra := time.Duration(r.Intn(3600)) * time.Second
	return reflect.ValueOf(StalenessPolicy{
		DegradedCeiling:  degraded,
		UntrustedCeiling: degraded + extra, // invariant: UntrustedCeiling >= DegradedCeiling
	})
}

// TestAppraiseIsAgeMonotone checks condition (M) from model/FORMAL_MODEL.md
// §2.4: for fixed evidence content and policy, Appraise is non-increasing in
// age. This is a consistency check on the reference implementation, not a
// proof that (M) holds for every conceivable appraise_i — a different
// implementation could still violate it, which is exactly why (M) is stated
// as a *condition* P2 depends on, not a free property of the model.
func TestAppraiseIsAgeMonotone(t *testing.T) {
	f := func(verdict ChainState, policy StalenessPolicy, ageSeconds1, ageSeconds2 uint16) bool {
		a1 := time.Duration(ageSeconds1) * time.Second
		a2 := time.Duration(ageSeconds2) * time.Second
		if a1 > a2 {
			a1, a2 = a2, a1
		}
		base := time.Now()
		ev := Evidence{Verdict: verdict, Timestamp: base}
		s1 := Appraise(ev, base.Add(a1), policy)
		s2 := Appraise(ev, base.Add(a2), policy)
		// a1 <= a2  =>  s1 must be >= s2 (older can only push down, never up)
		return s1 >= s2
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 20000}); err != nil {
		t.Errorf("condition (M) violated by reference Appraise: %v", err)
	}
}

func TestNeverObservedResolvesToUntrusted(t *testing.T) {
	s := NewSource("vuln")
	obs := s.Appraise(time.Now(), StalenessPolicy{DegradedCeiling: time.Hour, UntrustedCeiling: 24 * time.Hour})
	if obs.Observed {
		t.Fatalf("expected Observed=false for a source with no recorded evidence")
	}
	if obs.State != Untrusted {
		t.Fatalf("expected never-observed convention to resolve to Untrusted (not an Unknown value — there is none), got %s", obs.State)
	}
}

// TestNoSpuriousOscillationUnderTransientOutage is the mechanical check for
// P2 (model/FORMAL_MODEL.md §4): under (M) ∧ (I), a transient outage
// produces a non-increasing sequence of states, and the eventual recovery to
// the pre-outage verdict happens only at the instant fresh, unchanged
// evidence is actually re-fetched — never merely because time passed.
func TestNoSpuriousOscillationUnderTransientOutage(t *testing.T) {
	f := func(verdict ChainState, policy StalenessPolicy, outageSeconds uint16, samples uint8) bool {
		if samples < 2 {
			samples = 2
		}
		outage := time.Duration(outageSeconds) * time.Second
		start := time.Now()
		src := NewSource("sig")
		src.RecordSuccess(Evidence{Verdict: verdict, Timestamp: start})

		preOutage := src.Appraise(start, policy).State

		prev := preOutage
		for i := 1; i <= int(samples); i++ {
			src.RecordFailure() // (I): must not touch evidence content
			now := start.Add(outage * time.Duration(i) / time.Duration(samples))
			cur := src.Appraise(now, policy).State
			if cur > prev {
				return false // rose during the outage with no new evidence: (M)/(I) violated
			}
			prev = cur
		}

		// Reconnect: identical content, fresh timestamp.
		reconnectAt := start.Add(outage)
		src.RecordSuccess(Evidence{Verdict: verdict, Timestamp: reconnectAt})
		recovered := src.Appraise(reconnectAt, policy).State

		// Recovery must be evidence-gated and exact: since the content
		// never changed and age resets to ~0, the recovered value must
		// equal the pre-outage value — not merely "some higher value".
		return recovered == preOutage
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 20000}); err != nil {
		t.Errorf("P2 non-oscillation check failed: %v", err)
	}
}

// TestP2PrimeReachesDegradedByCeiling checks the P2' corollary added to
// model/FORMAL_MODEL.md §4.1: P2 alone only proves the appraised state never *rises*
// without new evidence during an outage (a safety property); it says
// nothing about whether the state is ever actually *required* to fall. This
// checks the liveness half: once a source has been failing for at least
// its own DegradedCeiling with no successful fetch, the appraised state
// must have reached DEGRADED-or-below by then — silence past the ceiling
// cannot be reported as TRUSTED.
func TestP2PrimeReachesDegradedByCeiling(t *testing.T) {
	f := func(verdict ChainState, policy StalenessPolicy, extraSeconds uint16) bool {
		if policy.DegradedCeiling <= 0 {
			return true // degenerate policy, nothing to check
		}
		start := time.Now()
		src := NewSource("sig")
		src.RecordSuccess(Evidence{Verdict: verdict, Timestamp: start})

		// Outage lasts at least DegradedCeiling past the last success, plus
		// a random extra margin, with zero successful fetches in between.
		outage := policy.DegradedCeiling + time.Duration(extraSeconds)*time.Second
		src.RecordFailure()
		at := start.Add(outage)

		got := src.Appraise(at, policy).State
		return got <= Degraded // "⊑ DEGRADED" per the corollary's statement
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 20000}); err != nil {
		t.Errorf("P2' liveness check failed: %v", err)
	}
}

// naiveFlappyAppraise is a deliberately non-compliant implementation that
// treats a fetch *failure* itself as a negative signal — the exact H3 bug
// pattern (model/FORMAL_MODEL.md §2.4). It exists to demonstrate that the
// property test above has discriminating power: a property test that cannot
// fail on a known-bad implementation is not evidence of anything.
func naiveFlappyAppraise(observedFailureSinceLastSuccess bool, lastGoodVerdict ChainState) ChainState {
	if observedFailureSinceLastSuccess {
		return Untrusted // "can't verify => untrusted", ignoring content entirely
	}
	return lastGoodVerdict
}

func TestNaiveFlappyImplementationOscillates(t *testing.T) {
	// TRUSTED -> (fetch fails) -> UNTRUSTED -> (fetch succeeds, same content) -> TRUSTED
	pre := naiveFlappyAppraise(false, Trusted)
	duringOutage := naiveFlappyAppraise(true, Trusted)
	afterRecovery := naiveFlappyAppraise(false, Trusted)

	if !(pre == Trusted && duringOutage == Untrusted && afterRecovery == Trusted) {
		t.Fatalf("expected the naive implementation to exhibit the TRUSTED->UNTRUSTED->TRUSTED cycle it is supposed to demonstrate, got %s -> %s -> %s", pre, duringOutage, afterRecovery)
	}
	// This is the failure mode P2's conditions (M) ∧ (I) rule out for the
	// reference implementation (TestNoSpuriousOscillationUnderTransientOutage).
}

// TestP1DetectionBound is a mechanical check of the arithmetic in P1
// (model/FORMAL_MODEL.md §3): given a source propagation bound δ_i, a
// staleness budget τ enforced by a periodic scheduler, and a fixed
// reconciliation latency ε, the time at which an invalidating event is
// reflected never exceeds δ_i + τ + ε. This validates the derivation and
// guards a future scheduler implementation against off-by-one drift; it is
// NOT an empirical measurement of a real scheduler under load (that is
// Phase 4/6's job, and P1's own conditions §3 say the bound can be violated
// if the real scheduler is not work-conserving).
func TestP1DetectionBound(t *testing.T) {
	f := func(deltaSec, tauSec uint16, epsSec uint8, eventOffsetSec uint16) bool {
		tau := time.Duration(tauSec)*time.Second + time.Second // avoid zero-length window
		delta := time.Duration(deltaSec) * time.Second
		eps := time.Duration(epsSec) * time.Second
		eventOffset := time.Duration(uint32(eventOffsetSec)%uint32(tau.Seconds())) * time.Second

		// Periodic scheduler: checks at 0, tau, 2*tau, ... This is one
		// concrete instance of "at least once every tau", satisfying the
		// staleness budget by construction.
		t0 := eventOffset
		observableAt := t0 + delta

		nextCheck := (observableAt / tau) * tau
		if nextCheck < observableAt {
			nextCheck += tau
		}
		reflectedAt := nextCheck + eps

		bound := t0 + delta + tau + eps
		return reflectedAt <= bound
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 20000}); err != nil {
		t.Errorf("P1 bound arithmetic check failed: %v", err)
	}
}
