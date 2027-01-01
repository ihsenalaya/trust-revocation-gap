//go:build linux

package main

import (
	"context"
	"testing"
	"time"
)

// A renewal that never completes stays denied, after a bounded delay.
func TestUnfinishedRenewalIsDenied(t *testing.T) {
	f, a := newFake(t)
	f.writeAnchor(5, "TRUSTED")
	start := time.Now()
	_, _, e := a.decision(context.Background(), quiet)
	took := time.Since(start)
	if e == nil || took < rereadBudget || took > rereadBudget+150*time.Millisecond || a.exhausted.Load() != 1 || a.rereads.Load() == 0 {
		t.Fatal(e, took, a.rereads.Load(), a.exhausted.Load())
	}
}

// A withdrawal is notified on the first read of the anchor, without any reread.
func TestWithdrawalNeverWaits(t *testing.T) {
	f, a := newFake(t)
	f.writeAnchor(5, "REVOKED")
	calls := 0
	start := time.Now()
	_, r, e := a.decision(context.Background(), func(u update) error { calls++; return nil })
	if calls == 0 || a.rereads.Load() != 0 || time.Since(start) > 50*time.Millisecond || (e == nil && r.Data["state"] == "TRUSTED") {
		t.Fatal(calls, a.rereads.Load(), e)
	}
}

// A withdrawal written while a renewal is being reread is taken at once.
func TestWithdrawalDuringReread(t *testing.T) {
	f, a := newFake(t)
	f.writeAnchor(5, "TRUSTED")
	var wrote, seen time.Time
	go func() {
		time.Sleep(60 * time.Millisecond)
		wrote = time.Now()
		f.writeAnchor(6, "REVOKED")
	}()
	_, _, e := a.decision(context.Background(), func(u update) error { seen = time.Now(); return nil })
	if e == nil || seen.IsZero() || seen.Sub(wrote) > rereadPause+30*time.Millisecond || a.exhausted.Load() != 0 {
		t.Fatal(e, seen.Sub(wrote), a.exhausted.Load())
	}
}

// Only a renewal under way may be read again. Every other mismatch is refused at once.
func TestOtherMismatchesAreImmediate(t *testing.T) {
	for name, damage := range map[string]func(f *fakeAPI){
		"rollback":         func(f *fakeAPI) { f.writeAnchor(3, "TRUSTED") },
		"anchor label":     func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); f.anc.Metadata.Labels["trg31.io/manager"] = "other" },
		"decision label":   func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); delete(f.dec.Metadata.Labels, selector) },
		"decision image":   func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); f.dec.Data["image"] = "other" },
		"decision state":   func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); f.dec.Data["state"] = "REVOKED" },
		"decision numeral": func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); f.dec.Data["generation"] = "04" },
		"same uid":         func(f *fakeAPI) { f.writeAnchor(5, "TRUSTED"); f.anc.Metadata.UID = decisionUID },
		"same generation":  func(f *fakeAPI) { f.dec.Data["decidedAt"] = "2025-12-31T23:59:59Z" },
		"malformed anchor": func(f *fakeAPI) { f.anc.Data["record"] = "{" },
		"missing status":   func(f *fakeAPI) { f.ata.Status.ObservedGeneration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f, a := newFake(t)
			damage(f)
			_, _, e := a.decision(context.Background(), quiet)
			if e == nil || a.rereads.Load() != 0 {
				t.Fatal("not refused at once", e, a.rereads.Load())
			}
		})
	}
}

// An object replaced between the two reads is a substitution, not a renewal.
func TestReplacedObjectIsImmediate(t *testing.T) {
	f, a := newFake(t)
	f.beforeRead = func(n int, _ string) {
		if n == 3 {
			f.mu.Lock()
			f.dec.Metadata.UID = uuid(77)
			f.mu.Unlock()
		}
	}
	if _, _, e := a.decision(context.Background(), quiet); e == nil || a.rereads.Load() != 0 {
		t.Fatal("substitution reread", e, a.rereads.Load())
	}
}

// The caller's deadline always wins over the reread budget.
func TestRereadHonoursContext(t *testing.T) {
	f, a := newFake(t)
	f.writeAnchor(5, "TRUSTED")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, _, e := a.decision(ctx, quiet); e == nil || time.Since(start) > 120*time.Millisecond {
		t.Fatal(e, time.Since(start))
	}
}
