//go:build linux

package main

import (
	"context"
	"maps"
	"testing"
	"testing/synctest"
	"time"
)

func TestPending32SingleShot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, b, r, m := fixture()
		r.Data["operational"] = "pending"
		old := initial(c, b.Pod, b.Parent)
		closed, e := transition(c, old, b, r, m, false)
		if e != nil || closed.Grant != 0 || closed.Pending != 1 {
			t.Fatal("no confirmed pending")
		}
		h := pendingHint32{single: true}
		h.afterDeny(old, closed, r, nil)
		start := time.Now()
		tick := start.Add(time.Second)
		boot := func() uint64 { return m.Boot + uint64(time.Since(start)) }
		calls := 0
		err := h.recheck(t.Context(), tick, boot, func(ctx context.Context) error {
			calls++
			if time.Since(start) != 125*time.Millisecond {
				t.Fatal("premature or late")
			}
			if d, ok := ctx.Deadline(); !ok || !d.Equal(tick.Add(-25*time.Millisecond)) {
				t.Fatal("regular tick not protected")
			}
			again := pendingHint32{single: true}
			again.afterDeny(closed, closed, r, nil)
			if again.until != 0 {
				t.Fatal("pending loop")
			}
			return reject
		})
		if calls != 1 || err != reject {
			t.Fatal("cycle not called once or error suppressed")
		}
	})
}

func TestPending32Skip(t *testing.T) {
	for _, why := range []string{"expired", "suspended", "failure", "closed", "not-trusted", "granted", "unchanged", "multiple", "late", "cancel", "short", "stale", "invalid"} {
		t.Run(why, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				tick := start.Add(time.Second)
				h := pendingHint32{single: true}
				r := response{Data: map[string]string{"state": "TRUSTED"}}
				p := lease{Generation: 161, Pending: 1, Deadline: uint64(3 * time.Second)}
				old := lease{Generation: 160, Grant: 1}
				at := uint64(time.Second)
				var err error
				switch why {
				case "expired":
					p.Deadline = at
				case "failure":
					err = reject
				case "closed":
					p.Pending = 0
				case "not-trusted":
					r.Data["state"] = "REVOKED"
				case "granted":
					p.Grant = 1
				case "unchanged":
					old = p
				case "multiple":
					h.single = false
				case "late":
					tick = start.Add(360 * time.Millisecond)
				case "cancel":
					time.AfterFunc(5*time.Millisecond, cancel)
				case "short":
					p.Deadline = at + uint64(370*time.Millisecond)
				case "stale":
					p.Generation = 159
				case "invalid":
					at = 0
				}
				h.afterDeny(old, p, r, err)
				err = h.recheck(ctx, tick, func() uint64 {
					if why == "suspended" && time.Since(start) > 0 {
						return p.Deadline
					}
					return at
				}, func(context.Context) error {
					t.Fatal("unwarranted extra cycle")
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestPending32LeaseBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		h := pendingHint32{single: true, until: uint64(1500 * time.Millisecond)}
		boot := func() uint64 { return uint64(time.Second + time.Since(start)) }
		err := h.recheck(t.Context(), start.Add(time.Second), boot, func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		})
		if err != context.DeadlineExceeded || time.Since(start) != 500*time.Millisecond {
			t.Fatal("deadline exceeded or shifted")
		}
	})
}

func TestPending32NewerDenialWins(t *testing.T) {
	c, b, r, m := fixture()
	r.Data["generation"] = "160"
	old, err := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if err != nil || old.Grant != 1 {
		t.Fatal("baseline")
	}
	current := r
	current.Data = maps.Clone(r.Data)
	current.Data["generation"] = "161"
	current.Data["decidedAt"] = "2026-01-01T00:00:01Z"
	current.Data["operational"] = "pending"
	p, err := transition(c, old, b, current, m, false)
	if err != nil || p.Grant != 0 || p.Pending != 1 || p.Generation != 161 {
		t.Fatal("grant not closed while renewal pending")
	}
	if x, err := transition(c, p, b, r, m, true); err == nil || x.Grant != 0 {
		t.Fatal("replayed unexpired grant")
	}
	denied := current
	denied.Data = maps.Clone(current.Data)
	denied.Data["generation"] = "162"
	denied.Data["decidedAt"] = "2026-01-01T00:00:02Z"
	denied.Data["state"] = "REVOKED"
	floor, err := transition(c, p, b, denied, m, false)
	if err != nil || floor.Grant != 0 || floor.Pending != 0 || floor.Generation != 162 {
		t.Fatal("revocation not retained")
	}
	current.Data["operational"] = "applied"
	if x, err := transition(c, floor, b, current, m, true); err == nil || x.Grant != 0 {
		t.Fatal("renewal overrode newer denial")
	}
}

// Real signature, opaque RV, receipt, ATA check and exact same-generation
// transition. This test never attaches to a host or contacts Kubernetes.
func TestPending32Confirmation(t *testing.T) {
	c, b, r, m, f, j, _ := authorityFixture(t)
	at := time.Unix(0, int64(m.UTC)).UTC()
	if verifyJournal(f, j, j, r, at) != nil {
		t.Fatal("fixture journal")
	}
	var a assessment
	a.Metadata.Generation = 1
	a.Status.ObservedGeneration = 1
	a.Status.TrustState = "TRUSTED"
	a.Status.Conditions = []condition{{Type: "TRG31Applied", Status: "True", ObservedGeneration: 1, Message: "generation=3 operational=applied"}}
	old := initial(c, b.Pod, b.Parent)
	wait, e := transition(c, old, b, r, m, applied(a, "4"))
	if e != nil || wait.Grant != 0 || wait.Pending != 1 {
		t.Fatal("stale ATA")
	}
	a.Status.Conditions[0].Message = "generation=4 operational=applied"
	r.Data["operational"] = "pending"
	p, e := transition(c, old, b, r, m, applied(a, "4"))
	if e != nil || p.Grant != 0 || p.Pending != 1 || p != wait {
		t.Fatal("premature grant")
	}
	r.Data["operational"] = "applied"
	r.Requested += 100
	r.Received += 100
	later := moment{m.Boot + uint64(pendingWait32), m.UTC + uint64(pendingWait32)}
	if verifyJournal(f, j, j, r, at.Add(pendingWait32)) != nil {
		t.Fatal("unchanged journal")
	}
	ok, e := transition(c, p, b, r, later, applied(a, "4"))
	if e != nil || ok.Grant != 1 || ok.Pending != 0 || ok.Deadline != p.Deadline || ok.Proof != p.Proof || ok.Requested != r.Requested || ok.Received != r.Received {
		t.Fatal("bad promotion")
	}
	changed := j
	changed.Metadata.ResourceVersion = "later"
	if verifyJournal(f, j, changed, r, at.Add(pendingWait32)) == nil {
		t.Fatal("changed journal")
	}
	changed = j
	changed.Data = maps.Clone(j.Data)
	changed.Data["signature"] = "invalid"
	if verifyJournal(f, changed, changed, r, at.Add(pendingWait32)) == nil {
		t.Fatal("forgery")
	}
	for _, why := range []string{"old", "proof", "expired", "runtime", "deadline", "terminal", "failed", "identity"} {
		got, proof, candidate, when := p, r, b, later
		proof.Data = maps.Clone(r.Data)
		switch why {
		case "old":
			proof.Data["generation"] = "3"
		case "proof":
			proof.Record += " "
		case "expired":
			when.UTC = p.Expires
		case "runtime":
			candidate.Child++
		case "deadline":
			when.Boot = p.Deadline
		case "terminal":
			got = got.deny()
		case "failed":
			proof.Data["operational"] = "failed"
		case "identity":
			proof.UID = uuid(41)
		}
		x, _ := transition(c, got, candidate, proof, when, true)
		if x.Grant != 0 || x.Pending != 0 {
			t.Fatal(why)
		}
	}
}
