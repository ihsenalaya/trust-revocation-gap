package bench

import (
	"path/filepath"
	"testing"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

func sampleScenario() Scenario {
	return Scenario{
		ID:          "TEST01",
		Description: "signature TRUSTED then source goes silent and stales out",
		RealOrSimulated: map[trust.SourceID]string{
			"sig": "test fixture, not a live-recorded scenario",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{
			"sig": {DegradedCeiling: 10 * time.Minute, UntrustedCeiling: 30 * time.Minute},
		},
		EnforcementPolicy: trustv1alpha1.EnforcementPolicy{
			OnRevoked:   trustv1alpha1.ActionQuarantine,
			OnDegraded:  trustv1alpha1.ActionAudit,
			OnUntrusted: trustv1alpha1.ActionBlockNewReplicas,
		},
		Steps: []Step{
			{
				Label: "t0: fresh trusted evidence",
				At:    0,
				Events: []SourceEvent{
					{SourceID: "sig", Kind: EventSuccess, Evidence: &trust.Evidence{Verdict: trust.Trusted, Timestamp: time.Unix(0, 0)}},
				},
			},
			{
				Label:  "t0+20m: no new evidence, past degraded ceiling",
				At:     20 * time.Minute,
				Events: nil,
			},
			{
				Label:  "t0+40m: still no new evidence, past untrusted ceiling",
				At:     40 * time.Minute,
				Events: nil,
			},
		},
	}
}

func TestRunIsDeterministic(t *testing.T) {
	s := sampleScenario()
	start := time.Unix(0, 0)
	a := Run(s, start)
	b := Run(s, start)
	if len(a) != len(b) {
		t.Fatalf("length mismatch: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("step %d differs between two runs of the same scenario: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestRunReflectsStalenessDegradation(t *testing.T) {
	s := sampleScenario()
	verdicts := Run(s, time.Unix(0, 0))
	if verdicts[0].Composite != trust.Trusted {
		t.Errorf("step 0: expected TRUSTED, got %s", verdicts[0].Composite)
	}
	if verdicts[1].Composite != trust.Degraded {
		t.Errorf("step 1 (past degraded ceiling): expected DEGRADED, got %s", verdicts[1].Composite)
	}
	if verdicts[2].Composite != trust.Untrusted {
		t.Errorf("step 2 (past untrusted ceiling): expected UNTRUSTED, got %s", verdicts[2].Composite)
	}
}

func TestReplayMatchesRecordedTrace(t *testing.T) {
	s := sampleScenario()
	start := time.Unix(0, 0)
	trace := Record(s, start, "unit test fixture")

	dir := t.TempDir()
	path := filepath.Join(dir, "trace.json")
	if err := SaveTrace(trace, path); err != nil {
		t.Fatalf("SaveTrace: %v", err)
	}

	loaded, err := LoadTrace(path)
	if err != nil {
		t.Fatalf("LoadTrace: %v", err)
	}

	result := Replay(loaded)
	if !result.Matches {
		t.Fatalf("offline replay did not match recorded verdicts: %v", result.Mismatches)
	}
}

// TestReplayDetectsTamperedTrace demonstrates the replay check has
// discriminating power (the same principle as Phase 1's
// TestNaiveFlappyImplementationOscillates): a trace file that has been
// altered after recording must fail replay, not silently pass.
func TestReplayDetectsTamperedTrace(t *testing.T) {
	s := sampleScenario()
	trace := Record(s, time.Unix(0, 0), "tamper-detection fixture")
	trace.RecordedVerdicts[1].Composite = trust.Trusted // deliberately wrong

	result := Replay(trace)
	if result.Matches {
		t.Fatalf("expected Replay to detect a tampered/incorrect recorded verdict, but it reported a match")
	}
	if len(result.Mismatches) == 0 {
		t.Fatalf("expected at least one reported mismatch")
	}
}
