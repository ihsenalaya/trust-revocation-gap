//go:build linux

package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
	"trg31/agent/internal/fence32"
)

func TestGuard35(t *testing.T) {
	c, b, r, m, f, _, _ := authorityFixture(t)
	old, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil {
		t.Fatal(e)
	}
	g := withdrawGuard35{old: old, pod: b.Pod, dep: b.Workload, cid: b.Runtime}
	var rec fence32.Record
	if json.Unmarshal([]byte(r.Record), &rec) != nil {
		t.Fatal("fixture")
	}
	if g.eligible(c, rec, m) {
		t.Fatal("trusted")
	}
	rec.Generation++
	rec.State = "REVOKED"
	rec.Action = "quarantine"
	rec.Decided = time.Unix(0, int64(m.UTC)).UTC()
	if !g.eligible(c, rec, m) {
		t.Fatal("withdrawal missed")
	}
	for _, key := range []string{"old", "gap", "wrong-uid", "image", "pending", "expired", "stale", "new-container", "new-pod", "changed-owner", "already-denied", "renewal", "future"} {
		t.Run(key, func(t *testing.T) {
			x, y := g, rec
			switch key {
			case "old":
				y.Generation--
			case "gap":
				y.Generation++
			case "wrong-uid":
				y.Binding.AssessmentUID = uuid(52)
			case "image":
				y.Binding.Image += "x"
			case "pending":
				x.old.Pending = 1
			case "expired":
				x.old.Deadline = m.Boot
			case "stale":
				y.Expires = time.Unix(0, int64(m.UTC))
			case "new-container":
				x.cid += "0"
			case "new-pod":
				x.pod = uuid(65)
			case "changed-owner":
				x.dep = uuid(84)
			case "already-denied":
				x.old = x.old.deny()
			case "renewal":
				y.State = "TRUSTED"
			case "future":
				y.Decided = y.Decided.Add(time.Second)
			}
			if x.eligible(c, y, m) {
				t.Fatal(key)
			}
		})
	}
	called := false
	g.deny = func(fence32.Record, string) error { called = true; return nil }
	s := service{cfg: c, proof: &evidence{authority: f}}
	ctx := context.WithValue(context.Background(), guardKey35{}, g)
	if s.guard35(ctx, cm{Metadata: metadata{UID: f.JournalUID}, Data: map[string]string{"signature": "invalid"}}) == nil || called {
		t.Fatal("invalid source")
	}
	if x, e := transition(c, old.deny(), b, r, m, true); e == nil && x.Grant != 0 {
		t.Fatal("replayed grant")
	}
}
