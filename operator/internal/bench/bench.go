// Package bench implements the mission's replayable fault-injection bench
// (Phase 3): a deterministic core that computes trust-state verdicts from a
// sequence of per-source events, plus a JSON trace format that separates
// "what was fed to the system" (real, recorded once, live) from "what
// verdict resulted" (recomputed at replay time, offline, with zero network
// dependency, and checked to still match).
//
// The determinism is not incidental: internal/trust's Appraise/Composite
// take `now` as an explicit argument rather than reading a clock, precisely
// so this package can drive them from a recorded relative-time schedule
// with no wall-clock dependency at replay time.
package bench

import (
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/policy"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// EventKind distinguishes a successful evidence fetch from a failed one.
// It deliberately mirrors trust.Source's RecordSuccess/RecordFailure
// distinction (input-integrity condition (I), model/FORMAL_MODEL.md §2.4):
// a "failure" event never carries Evidence, by construction of the type.
type EventKind string

const (
	EventSuccess EventKind = "success"
	EventFailure EventKind = "failure"
)

// SourceEvent is one source's outcome at one Step.
type SourceEvent struct {
	SourceID trust.SourceID `json:"sourceId"`
	Kind     EventKind      `json:"kind"`
	Evidence *trust.Evidence `json:"evidence,omitempty"` // nil iff Kind==EventFailure
}

// Step is one point in scenario time (relative to the scenario's start) at
// which zero or more sources report an outcome, followed by a full
// recomputation of the composite verdict.
type Step struct {
	Label  string        `json:"label"`
	At     time.Duration `json:"at"`
	Events []SourceEvent `json:"events"`

	// PolicyOverride models F14 ("policy modified after deployment"): if
	// set, it replaces the active enforcement policy from this step
	// onward. This is a deliberate, minimal extension to the core
	// (everything else about a Scenario is fixed at construction) because
	// a live deployment's policy is exactly the kind of thing an operator
	// changes without recreating the object — the bench should be able to
	// represent that without a parallel scenario format.
	PolicyOverride *trustv1alpha1.EnforcementPolicy `json:"policyOverride,omitempty"`
}

// Verdict is the full, mandatory-instrumentation result of one Step —
// deliberately the same shape the live controller computes and records in
// CRD status (see artifacttrustassessment_controller.go), so the bench is
// checking the same code paths, not a parallel reimplementation.
type Verdict struct {
	Composite     trust.ChainState              `json:"composite"`
	BindingSource trust.SourceID                `json:"bindingSource"`
	BindingAge    time.Duration                 `json:"bindingAge"`
	Action        trustv1alpha1.EnforcementAction `json:"action,omitempty"`
	HasAction     bool                          `json:"hasAction"`
}

// Scenario is a fully self-contained, replayable fault scenario: fixed
// per-source staleness policies, a fixed enforcement policy, and a
// sequence of Steps with concrete (already-recorded) Evidence values. It
// has no reference to any live collector, network client, or Kubernetes
// object — Run is a pure function of a Scenario and a start time.
type Scenario struct {
	ID              string                                  `json:"id"`
	Description     string                                  `json:"description"`
	RealOrSimulated map[trust.SourceID]string                `json:"realOrSimulated"` // per-source provenance note, e.g. "real: cosign verify against cgr.dev/chainguard/static" or "simulated: frozen-source fault injector (disclosed)"
	StalenessPolicies map[trust.SourceID]trust.StalenessPolicy `json:"stalenessPolicies"`
	EnforcementPolicy trustv1alpha1.EnforcementPolicy         `json:"enforcementPolicy"`
	Steps           []Step                                  `json:"steps"`
}

// Run executes a Scenario deterministically from a fixed start time. Two
// calls with the same (scenario, start) always produce the same Trace —
// this is the property CONFORMITE-P3.md's offline-replay check verifies.
func Run(s Scenario, start time.Time) []Verdict {
	sources := map[trust.SourceID]*trust.Source{}
	getSource := func(id trust.SourceID) *trust.Source {
		if src, ok := sources[id]; ok {
			return src
		}
		src := trust.NewSource(id)
		sources[id] = src
		return src
	}

	activePolicy := s.EnforcementPolicy
	verdicts := make([]Verdict, 0, len(s.Steps))
	for _, step := range s.Steps {
		if step.PolicyOverride != nil {
			activePolicy = *step.PolicyOverride
		}
		now := start.Add(step.At)
		for _, ev := range step.Events {
			src := getSource(ev.SourceID)
			switch ev.Kind {
			case EventSuccess:
				if ev.Evidence != nil {
					src.RecordSuccess(*ev.Evidence)
				}
			case EventFailure:
				src.RecordFailure()
			}
		}
		// Every configured source is appraised at every step, even ones
		// with no event this step — this is exactly what the live
		// controller does each reconcile (internal/controller), and it is
		// what lets a source's staleness alone (no new event) still move
		// the composite, per P1/P2.
		obs := make([]trust.Observation, 0, len(s.StalenessPolicies))
		for id := range s.StalenessPolicies {
			obs = append(obs, getSource(id).Appraise(now, s.StalenessPolicies[id]))
		}
		composite, binding := trust.CompositeWithExplanation(obs)
		action, hasAction := policy.Decide(composite, activePolicy)
		verdicts = append(verdicts, Verdict{
			Composite:     composite,
			BindingSource: binding.ID,
			BindingAge:    binding.Age,
			Action:        action,
			HasAction:     hasAction,
		})
	}
	return verdicts
}
