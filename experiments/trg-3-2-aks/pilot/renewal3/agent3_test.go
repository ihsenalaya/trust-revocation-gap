//go:build linux

package main

import (
	"encoding/json"
	"maps"
	"testing"
	"time"
	"trg31/agent/internal/fence32"
)

func TestRenewal3Phase(t *testing.T) {
	for i := 0; i < 1000; i++ {
		now := time.Unix(1, int64(i)*1e6)
		first := firstSlot32(now)
		if first.Nanosecond() != 650000000 || !first.After(now) || first.Sub(now) > time.Second {
			t.Fatal(i)
		}
		for _, lag := range []time.Duration{0, time.Millisecond, 950 * time.Millisecond, time.Second, 3700 * time.Millisecond} {
			next := advanceSlot32(first, first.Add(lag))
			if !next.After(first.Add(lag)) || next.Sub(first.Add(lag)) > time.Second || next.Nanosecond() != 650000000 {
				t.Fatal(i, lag)
			}
		}
	}
}
func TestRenewal3Split(t *testing.T) {
	c, b, r, m, f, j, key := authorityFixture(t)
	now := time.Unix(0, int64(m.UTC)).UTC()
	prev, e := f.Open(j.Metadata.UID, j.Data, now)
	if e != nil {
		t.Fatal(e)
	}
	old, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil {
		t.Fatal(e)
	}
	next := prev
	next.Generation++
	next.Version++
	next.Issued = next.Issued.Add(time.Second)
	next.Decided = next.Issued
	next.Expires = next.Issued.Add(12 * time.Second)
	raw, _ := json.Marshal(next)
	labels := map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}
	a := cm{metadata{Name: "trg31-anchor", Namespace: c.Namespace, UID: r.Anchor, ResourceVersion: "r2", Labels: labels}, map[string]string{"record": string(raw)}}
	q := cm{metadata{Name: "trg31-decision", Namespace: c.Namespace, UID: r.UID, ResourceVersion: "r1", Labels: labels}, maps.Clone(r.Data)}
	d := startTrace32(t.Context(), old)
	d.seen(prev, r.Record, now)
	if !d.ahead32(c, q, a, now) {
		t.Fatal("legitimate rotation")
	}
	for _, bad := range []string{"different-scope", "revoked", "foreign", "jump", "same-version", "conflict", "expired", "future", "wrong-old", "pending"} {
		x, y, n := a, q, next
		y.Data = maps.Clone(q.Data)
		switch bad {
		case "different-scope":
			n.Binding.SpecHash = "different"
		case "revoked":
			n.State = "REVOKED"
		case "foreign":
			x.Metadata.UID = uuid(42)
		case "jump":
			n.Generation++
		case "same-version":
			n.Version--
		case "conflict":
			x.Metadata.Labels = nil
		case "expired":
			n.Expires = now.Add(5 * time.Millisecond)
		case "future":
			n.Decided = now.Add(time.Nanosecond)
		case "wrong-old":
			y.Data["expiresAt"] = ""
		case "pending":
			y.Data["operational"] = "pending"
		}
		v, _ := json.Marshal(n)
		x.Data = map[string]string{"record": string(v)}
		if d.ahead32(c, y, x, now) {
			t.Fatal(bad)
		}
	}
	// mixed uses the actual wall clock. Test its exact new hint using
	// the deterministic caller time, then all non-optional release vetoes.
	d.Stage = "channel_mixed"
	d.transient = true
	d.gate.ahead = hash(string(raw))
	h := pendingHint32{single: true}
	g := d.afterClose(&h, old, 233, nil)
	if g.seq != 233 || g.floor != old.Generation || g.until != old.Deadline {
		t.Fatal("floor moved")
	}
	current := j
	current.Metadata.ResourceVersion = "new"
	current.Data, e = f.Seal(string(raw), key, now)
	if e != nil {
		t.Fatal(e)
	}
	rr := r
	rr.Record = string(raw)
	rr.Data = maps.Clone(r.Data)
	rr.Data["generation"] = "5"
	rr.Data["decidedAt"] = next.Decided.Format(time.RFC3339Nano)
	rr.Data["expiresAt"] = next.Expires.Format(time.RFC3339Nano)
	if verifyJournal(f, j, current, rr, now) == nil || verifyJournal(f, current, current, rr, now) != nil {
		t.Fatal("signature bracket")
	}
	l, e := transition(c, old.deny(), b, rr, m, true)
	if e != nil {
		t.Fatal(e)
	}
	tr := startTrace32(t.Context(), old.deny())
	tr.guard = g
	tr.From = g.seq
	tr.Stage = "verified"
	tr.seen(next, string(raw), now)
	if tr.grantOK(old.deny(), l, rr, m.Boot) {
		t.Fatal("single read")
	}
	tr.seen(next, string(raw), now)
	if !tr.grantOK(old.deny(), l, rr, m.Boot) {
		t.Fatal("new signed authority rejected")
	}
	if tr.grantOK(old.deny(), l, rr, g.until) {
		t.Fatal("expired")
	}
	tr.guard.ahead = hash("changed")
	if tr.grantOK(old.deny(), l, rr, m.Boot) {
		t.Fatal("different successor")
	}
	tr.guard = g
	tr.seen(fence32.Record{State: "REVOKED"}, "", now)
	if tr.grantOK(old.deny(), l, rr, m.Boot) {
		t.Fatal("withdrawal ignored")
	}
}
