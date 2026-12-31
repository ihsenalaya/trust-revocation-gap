package controller

import (
	"context"
	"errors"
	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
	"time"
)

func TestPRPair(t *testing.T) {
	a, b := errors.New("a"), errors.New("b")
	j := make(chan bool)
	l, r := prPair(func() error { close(j); return a }, func() error {
		select {
		case <-j:
			return b
		case <-time.After(time.Second):
			return nil
		}
	})
	if l != a || r != b {
		t.Fatal("missing response")
	}
	if prWhere(prStage("evict", prStage("cohort_read", a))) != "cohort_read" {
		t.Fatal("stage")
	}
	if prReason(errors.New("termination or replacement still visible")) != "termination_or_replacement_still_visible" {
		t.Fatal("reason")
	}
}

type prCapture struct {
	client.Client
	bad bool
}

func (s *prCapture) Update(ctx context.Context, obj client.Object, _ ...client.UpdateOption) error {
	ctx.Value(prCodeKey{}).(*prStatus).code.Store(200)
	obj.SetResourceVersion("new")
	if s.bad {
		obj.SetUID(types.UID("other"))
	}
	return nil
}
func TestPRValidateWrite(t *testing.T) {
	dst := &prCapture{}
	c := &control31{Client: dst, backend: "B", ns: fixNS, work: "pr-15-27", verifyTarget: func(*v.ArtifactTrustAssessment) bool { return true }}
	f := &frame31{}
	f.dep.UID = "dep"
	f.ata.UID = "ata"
	f.desired.Binding = binding31{Backend: "B", AssessmentUID: "ata", WorkloadUID: "dep", Image: "test"}
	f.desired.Generation = 9
	f.desired.State = v.TrustStateRevoked
	f.desired.Action = v.ActionEvict
	cm := &core.ConfigMap{}
	cm.Name = c.p3name(channel31)
	cm.Namespace = fixNS
	cm.ResourceVersion = "old"
	cm.UID = "u"
	cm.Labels = c.labels(f)
	data := f.desired.data("applied")
	cm.Data = data
	ctx := context.WithValue(context.Background(), dispatchID{}, "test")
	if e := c.prWrite(ctx, f, cm.DeepCopy(), channel31, data, false); e != nil {
		t.Fatal(e)
	}
	dst.bad = true
	if e := c.prWrite(ctx, f, cm.DeepCopy(), channel31, data, false); !errors.Is(e, prMismatch) {
		t.Fatal("uid changed", e)
	}
	if e := c.prWrite(context.Background(), f, cm.DeepCopy(), channel31, data, false); !errors.Is(e, prMismatch) {
		t.Fatal("no scope", e)
	}
}
