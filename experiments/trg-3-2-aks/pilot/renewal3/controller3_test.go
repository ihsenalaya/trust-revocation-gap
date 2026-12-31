// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Record the channel writes without replacing the existing authenticated
// evidence, reconcilers, API conflict checks or the signed journal fixture.
type captureWrites3 struct {
	client.Client
	ops []string
}

func (c *captureWrites3) Update(ctx context.Context, o client.Object, opts ...client.UpdateOption) error {
	if v, ok := o.(*core.ConfigMap); ok && v.Name == channel31 {
		c.ops = append(c.ops, v.Data["state"]+"/"+v.Data["operational"])
	}
	return c.Client.Update(ctx, o, opts...)
}
func live3(t *testing.T) (*lab31, *captureWrites3) {
	t.Helper()
	l := new32(t)
	l.c.backend = "C"
	l.c.store.config.Backend = "C"
	l.emit32("grant", 1)
	l.must()
	l.check32(1, "TRUSTED")
	l.decision("TRUSTED", "applied")
	w := &captureWrites3{Client: l.c.Client}
	l.c.Client = w
	return l, w
}
func TestTRG32Continuous(t *testing.T) {
	l, w := live3(t)
	l.emit32("renew", 2)
	l.must()
	l.check32(2, "TRUSTED")
	if !reflect.DeepEqual(w.ops, []string{"TRUSTED/applied"}) {
		t.Fatalf("writes: %v", w.ops)
	}
	var f frame31
	must31(t, l.c.load(bg31, &f))
	if f.ata.Status.Conditions[0].Message != "generation=2 operational=applied" ||
		!f.before.Expires.Equal(l.now.Add(12*time.Second)) {
		t.Fatal("missing confirmation or extended lease")
	}
	w.ops = nil
	l.emit32("revoke", 3)
	l.must()
	l.check32(3, "REVOKED")
	if len(w.ops) < 2 || w.ops[0] != "REVOKED/pending" || w.ops[len(w.ops)-1] != "REVOKED/applied" {
		t.Fatal(w.ops)
	}
	w.ops = nil
	l.emit32("grant", 4)
	l.must()
	l.check32(4, "TRUSTED")
	if len(w.ops) < 2 || w.ops[0] != "TRUSTED/pending" || w.ops[len(w.ops)-1] != "TRUSTED/applied" {
		t.Fatal(w.ops)
	}
}
func TestTRG32ContinuousVeto(t *testing.T) {
	l, _ := live3(t)
	l.emit32("renew", 2)
	var f frame31
	must31(t, l.c.load(bg31, &f))
	_, e := l.c.recover32(bg31, &f)
	must31(t, e)
	f.desired, e = l.c.appraise(bg31, &f)
	must31(t, e)
	if !l.c.continuous32(&f, l.now) {
		t.Fatal("fixture")
	}
	for name, change := range map[string]func(*frame31){
		"drift":       func(x *frame31) { x.desired.Binding.SpecHash = "different" },
		"stale":       func(x *frame31) { x.desired.Version = x.before.Version },
		"pending":     func(x *frame31) { x.public.Data = x.before.data("pending") },
		"revoked":     func(x *frame31) { x.desired.State = "REVOKED" },
		"wrong-key":   func(x *frame31) { x.journal.Data = map[string]string{"record": x.anchor.Data["record"]} },
		"unconfirmed": func(x *frame31) { x.ata.Status.Conditions = nil },
		"workload":    func(x *frame31) { x.dep.Generation++ },
		"missing":     func(x *frame31) { x.public.UID = "" }} {
		cp := f
		change(&cp)
		if l.c.continuous32(&cp, l.now) {
			t.Fatal(name)
		}
	}
	if l.c.continuous32(&f, f.before.Expires.Add(-5*time.Millisecond)) {
		t.Fatal("old lease")
	}
}
func TestTRG32ContinuousCAS(t *testing.T) {
	for _, key := range []string{"external", anchor31, channel31, "status"} {
		t.Run(key, func(t *testing.T) {
			l, _ := live3(t)
			l.emit32("renew", 2)
			l.faults[key] = []int{409}
			l.fail()
			if key == "external" {
				l.check32(1, "TRUSTED")
			}
			if key == anchor31 {
				var a core.ConfigMap
				l.get(anchor31, &a)
				j := l.external32()
				if _, e := l.c.store.config.VerifyDecision(string(j.UID), j.Data, a.Data["record"], l.now); e == nil {
					t.Fatal("split")
				}
			}
			l.emit32("revoke", 3)
			l.must()
			l.decision("REVOKED", "applied")
		})
	}
}
func TestTRG32ControllerSlot(t *testing.T) {
	for i := 0; i < 1000; i++ {
		now := time.Unix(100, int64(i)*1e6)
		wait := slotDelay32("C", nil, time.Second, now)
		if wait <= 0 || wait > time.Second || now.Add(wait).Nanosecond() != 0 ||
			slotDelay32("C", errors.New("fault"), time.Second, now) != time.Second ||
			slotDelay32("B", nil, time.Second, now) != time.Second {
			t.Fatal(i)
		}
	}
}
