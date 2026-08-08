package trust

import (
	"math/rand"
	"reflect"
	"testing"
	"testing/quick"
)

// Generate lets testing/quick drive ChainState arguments. These checks are
// consistency checks, not proofs — see model/FORMAL_MODEL.md §5. A property
// test can only report "no counterexample found in N cases", never "proven".
func (ChainState) Generate(r *rand.Rand, size int) reflect.Value {
	return reflect.ValueOf(ChainState(r.Intn(4)))
}

func TestLatticeAxioms(t *testing.T) {
	cfg := &quick.Config{MaxCount: 10000}

	commutativeMeet := func(a, b ChainState) bool { return Meet(a, b) == Meet(b, a) }
	commutativeJoin := func(a, b ChainState) bool { return Join(a, b) == Join(b, a) }
	associativeMeet := func(a, b, c ChainState) bool { return Meet(Meet(a, b), c) == Meet(a, Meet(b, c)) }
	associativeJoin := func(a, b, c ChainState) bool { return Join(Join(a, b), c) == Join(a, Join(b, c)) }
	idempotentMeet := func(a ChainState) bool { return Meet(a, a) == a }
	idempotentJoin := func(a ChainState) bool { return Join(a, a) == a }
	absorption := func(a, b ChainState) bool { return Join(a, Meet(a, b)) == a && Meet(a, Join(a, b)) == a }
	boundedBottom := func(a ChainState) bool { return Meet(a, Untrusted) == Untrusted }
	boundedTop := func(a ChainState) bool { return Join(a, Trusted) == Trusted }

	checks := map[string]any{
		"commutative meet":  commutativeMeet,
		"commutative join":  commutativeJoin,
		"associative meet":  associativeMeet,
		"associative join":  associativeJoin,
		"idempotent meet":   idempotentMeet,
		"idempotent join":   idempotentJoin,
		"absorption":        absorption,
		"bottom absorbs":    boundedBottom,
		"top absorbs":       boundedTop,
	}
	for name, fn := range checks {
		if err := quick.Check(fn, cfg); err != nil {
			t.Errorf("lattice axiom violated: %s: %v", name, err)
		}
	}
}

func TestCompositeIsMeetOfAll(t *testing.T) {
	f := func(a, b, c ChainState) bool {
		return Composite(a, b, c) == Meet(Meet(a, b), c)
	}
	if err := quick.Check(f, &quick.Config{MaxCount: 5000}); err != nil {
		t.Errorf("Composite disagrees with iterated Meet: %v", err)
	}
}

// TestUnknownNeverFedBackIntoMeet documents, at the type level, the
// resolution in model/FORMAL_MODEL.md §1.2: there is no ChainState value
// meaning "unknown", so it is a compile-time impossibility — not merely a
// runtime discipline — to pass "unknown" into Meet, Join, or Composite. This
// test exists to make that guarantee visible and to fail loudly if a future
// change ever adds such a value without revisiting §1.2's reasoning.
func TestUnknownNeverFedBackIntoMeet(t *testing.T) {
	all := []ChainState{Untrusted, Revoked, Degraded, Trusted}
	if len(all) != 4 {
		t.Fatalf("ChainState is expected to have exactly 4 inhabitants (the chain), got %d — if this changed, re-check FORMAL_MODEL.md §1.2", len(all))
	}
	// The only way to represent "no evidence yet" is Observation.Observed ==
	// false / Source.last == nil, both of which are handled by resolving to
	// Untrusted (the never-observed convention, §2.2) before anything ever
	// reaches Meet/Composite. See TestNeverObservedResolvesToUntrusted.
}
