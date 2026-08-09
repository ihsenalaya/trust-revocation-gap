package trust

import "time"

// Evidence is one source's most recently, successfully retrieved artifact
// evidence: the verdict it would justify if consumed immediately, and the
// timestamp it carries (FORMAL_MODEL.md §2.1, RFC 9334 §10.1 explicit
// timekeeping via synchronized clocks — this model does not use nonces or
// epoch IDs, see FORMAL_MODEL.md §2.5).
type Evidence struct {
	Verdict   ChainState
	Timestamp time.Time
}

// StalenessPolicy is the age-dependent part of P(t) in
// CT(a,t) = ⊓_i appraise_i(E_i(t), age_i(t), P(t)): it caps how trusted a
// piece of evidence may be treated as, purely as a function of its age.
type StalenessPolicy struct {
	// DegradedCeiling: once evidence is at least this old, the verdict it
	// can justify is capped at Degraded, regardless of its own content.
	DegradedCeiling time.Duration
	// UntrustedCeiling: once evidence is at least this old, the verdict is
	// capped at Untrusted. Must be >= DegradedCeiling.
	UntrustedCeiling time.Duration
}

func (p StalenessPolicy) ceiling(age time.Duration) ChainState {
	switch {
	case age >= p.UntrustedCeiling:
		return Untrusted
	case age >= p.DegradedCeiling:
		return Degraded
	default:
		return Trusted
	}
}

// Appraise implements the reference appraise_i from FORMAL_MODEL.md §2.2. It
// satisfies condition (M) (age-monotonicity, §2.4) by construction: for
// fixed ev and policy, ceiling(age) is non-increasing in age, and Meet of a
// fixed value with a non-increasing ceiling is itself non-increasing.
// TestAppraiseIsAgeMonotone checks this empirically over random inputs.
func Appraise(ev Evidence, now time.Time, policy StalenessPolicy) ChainState {
	// clock-skew guard; not a claim that skew cannot happen (see FORMAL_MODEL.md §2.5)
	age := max(now.Sub(ev.Timestamp), 0)
	return Meet(ev.Verdict, policy.ceiling(age))
}

// Source holds one evidence source's state for one artifact. It is the
// concrete mechanism behind condition (I) (input integrity, FORMAL_MODEL.md
// §2.4): the only way `last` changes is RecordSuccess. RecordFailure is a
// no-op on evidence content — a fetch failure can only make the *next*
// Appraise call see a larger age, it can never fabricate a different
// Verdict. This is what rules out the H3 flapping bug (fetch failure
// mistaken for a negative signal) at the type level rather than by
// convention.
type Source struct {
	ID   SourceID
	last *Evidence
}

type SourceID string

func NewSource(id SourceID) *Source {
	return &Source{ID: id}
}

// RecordSuccess stores newly, successfully retrieved evidence. This is the
// only method that may change what Appraise will return independent of the
// passage of time.
func (s *Source) RecordSuccess(ev Evidence) {
	e := ev
	s.last = &e
}

// RecordFailure documents that a fetch attempt failed. Deliberately empty:
// see the Source doc comment. It exists so call sites make the failure case
// explicit instead of silently doing nothing, and so instrumentation (the
// controller layer) has a hook to log the failed attempt without touching
// evidence state.
func (s *Source) RecordFailure() {}

// Observation is a per-source appraisal result, carrying enough information
// for the mandatory instrumentation required by the mission brief: which
// source produced the binding (most conservative) verdict, and how old its
// evidence was when the decision was made.
type Observation struct {
	ID       SourceID
	State    ChainState
	Age      time.Duration
	Observed bool // false iff this source has never returned evidence
}

// EvidenceTimestamp returns the real timestamp of the most recently
// recorded evidence, and whether any has ever been recorded. Callers that
// persist and later reconstruct evidence across a process boundary (the
// controller, restoring from status on the next reconcile) must use this
// directly rather than reconstructing a timestamp from a previously
// reported age — an age is relative to the moment it was computed, so
// re-deriving "now - age" with a LATER now silently loses however much
// time has passed since that age was written.
func (s *Source) EvidenceTimestamp() (time.Time, bool) {
	if s.last == nil {
		return time.Time{}, false
	}
	return s.last.Timestamp, true
}

// Appraise implements the "required collector convention" of
// FORMAL_MODEL.md §2.2: a source that has never returned evidence appraises
// to Untrusted, not to an UNKNOWN value — UNKNOWN never enters this
// algebra (see lattice.go doc comment and §1.2).
func (s *Source) Appraise(now time.Time, policy StalenessPolicy) Observation {
	if s.last == nil {
		return Observation{ID: s.ID, State: Untrusted, Age: 0, Observed: false}
	}
	age := max(now.Sub(s.last.Timestamp), 0)
	return Observation{
		ID:       s.ID,
		State:    Appraise(*s.last, now, policy),
		Age:      age,
		Observed: true,
	}
}

// CompositeWithExplanation folds Meet over all observations and additionally
// identifies the binding observation — the (first, in input order)
// observation whose State equals the composite — so the caller can emit the
// instrumentation event the mission requires: "transitioned to X because
// source S reported state Y at evidence age A". Ties are broken by input
// order deterministically; when several sources are equally conservative,
// the first one supplied is reported as binding.
func CompositeWithExplanation(obs []Observation) (composite ChainState, binding Observation) {
	if len(obs) == 0 {
		panic("trust: CompositeWithExplanation called with no observations")
	}
	composite = obs[0].State
	binding = obs[0]
	for _, o := range obs[1:] {
		if o.State < composite {
			composite = o.State
			binding = o
		}
	}
	return composite, binding
}
