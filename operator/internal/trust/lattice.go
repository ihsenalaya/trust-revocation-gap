// Package trust implements the trust-state chain, appraisal, and composition
// rules formalized in model/FORMAL_MODEL.md. It has no Kubernetes
// dependencies so it can be tested and reasoned about in isolation from the
// controller that drives it.
package trust

import "fmt"

// ChainState is an element of the bounded lattice (T, ⊑) := the 4-element
// chain UNTRUSTED ⊏ REVOKED ⊏ DEGRADED ⊏ TRUSTED (FORMAL_MODEL.md §1.1).
//
// UNKNOWN is deliberately not a ChainState value. Per FORMAL_MODEL.md §1.2,
// treating "no evidence yet" as a fifth value that participates in Meet/Join
// would let it behave as the lattice's top under the order induced by the
// meet operation — i.e. silence would be equivalent to full trust. UNKNOWN
// is represented one level up, by the absence of an Observation (see
// Observed in appraisal.go), and the type system here makes it impossible to
// pass "unknown" into Meet/Join/Composite: there is no value of ChainState
// that means that.
type ChainState int

const (
	Untrusted ChainState = iota
	Revoked
	Degraded
	Trusted
)

func (s ChainState) String() string {
	switch s {
	case Untrusted:
		return "UNTRUSTED"
	case Revoked:
		return "REVOKED"
	case Degraded:
		return "DEGRADED"
	case Trusted:
		return "TRUSTED"
	default:
		return fmt.Sprintf("ChainState(%d)", int(s))
	}
}

// Meet is ⊓ over the chain: the greatest lower bound, i.e. min under the
// total order Untrusted < Revoked < Degraded < Trusted. This is the
// composition rule for contradictory evidence (FORMAL_MODEL.md §2.3): the
// most conservative source wins, and Untrusted is absorbing.
func Meet(a, b ChainState) ChainState {
	if a < b {
		return a
	}
	return b
}

// Join is ⊔ over the chain: the least upper bound, i.e. max.
func Join(a, b ChainState) ChainState {
	if a > b {
		return a
	}
	return b
}

// Composite folds Meet over every configured source's current appraisal for
// one artifact. It requires at least one source — a reconciler with zero
// configured sources for an artifact is a configuration error handled
// upstream, not a case Composite has to model as "unknown".
func Composite(states ...ChainState) ChainState {
	if len(states) == 0 {
		panic("trust: Composite called with no per-source states; this is a caller bug, not an UNKNOWN case — see FORMAL_MODEL.md §1.2")
	}
	acc := states[0]
	for _, s := range states[1:] {
		acc = Meet(acc, s)
	}
	return acc
}
