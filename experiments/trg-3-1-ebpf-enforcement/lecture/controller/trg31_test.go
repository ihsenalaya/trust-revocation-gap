// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	p "k8s.io/api/policy/v1"
	ae "k8s.io/apimachinery/pkg/api/errors"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var bg31 = context.Background()

type lab31 struct {
	t         *testing.T
	c         *control31
	base      client.WithWatch
	now       time.Time
	key       ed25519.PrivateKey
	wire      []byte
	faults    map[string][]int
	evictions int
}

func must31(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func (l *lab31) get(n string, obj client.Object) {
	l.t.Helper()
	must31(l.t, l.base.Get(bg31, l.c.key(n), obj))
}
func (l *lab31) must() { l.t.Helper(); must31(l.t, l.c.step(bg31)) }
func (l *lab31) fail() {
	l.t.Helper()
	if l.c.step(bg31) == nil {
		l.t.Fatal("accepted unsafe or failed operation")
	}
}
func (l *lab31) reboot() { c := *l.c; l.c = &c }
func (l *lab31) fault(name string) error {
	xs := l.faults[name]
	if len(xs) == 0 {
		return nil
	}
	l.faults[name] = xs[1:]
	switch xs[0] {
	case 409:
		return ae.NewConflict(schema.GroupResource{Resource: "tests"}, name, errors.New("stale RV"))
	case 429:
		return ae.NewTooManyRequests("quota", 1)
	case 503:
		return ae.NewServiceUnavailable("service unavailable")
	}
	return nil
}
func (l *lab31) Do(req *http.Request) (*http.Response, error) {
	if req.Method != "GET" || !strings.HasSuffix(req.URL.Path, l.c.image) {
		return nil, errors.New("bad path")
	}
	if err := l.fault("source"); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(l.wire))}, nil
}
func (l *lab31) issue(subject, state string, version int64, when time.Time) {
	b64 := base64.StdEncoding.EncodeToString
	stmt := map[string]any{"subject": subject, "status": state, "version": version, "issued_at": when.UTC().Format(time.RFC3339Nano), "reason": "fixture"}
	msg, _ := json.Marshal(stmt)
	l.wire, _ = json.Marshal(map[string]any{"statement": stmt, "payload_b64": b64(msg), "signature_b64": b64(ed25519.Sign(l.key, msg)), "signing_key_b64": b64(l.key.Public().(ed25519.PublicKey)), "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(msg))})
}
func (l *lab31) next(state string, ver int64) {
	l.now = l.now.Add(time.Second)
	l.issue(l.c.image, state, ver, l.now)
}
func (l *lab31) decision(state, op string) map[string]string {
	l.t.Helper()
	var cm core.ConfigMap
	l.get(channel31, &cm)
	x := cm.Data
	if x["state"] != state || x["operational"] != op || x["assessmentUID"] != "ata-uid" || x["workloadUID"] != "work-uid" || x["image"] != l.c.image || x["backend"] != l.c.backend {
		l.t.Fatalf("wrong channel %v", x)
	}
	return x
}
func (l *lab31) scale(n int32) {
	var d apps.Deployment
	l.get(l.c.work, &d)
	d.Spec.Replicas = &n
	must31(l.t, l.base.Update(bg31, &d))
}
func ref31(kind, name string, id types.UID) []m.OwnerReference {
	yes := true
	return []m.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: id, Controller: &yes}}
}
func (l *lab31) pod(name string) {
	var d apps.Deployment
	l.get(l.c.work, &d)
	rs := &apps.ReplicaSet{ObjectMeta: m.ObjectMeta{Name: "rs", Namespace: l.c.ns, UID: "rs-uid", OwnerReferences: ref31("Deployment", d.Name, d.UID)}, Spec: apps.ReplicaSetSpec{Selector: d.Spec.Selector, Template: d.Spec.Template}}
	if err := l.base.Create(bg31, rs); err != nil && !ae.IsAlreadyExists(err) {
		l.t.Fatal(err)
	}
	pod := &core.Pod{ObjectMeta: m.ObjectMeta{Name: name, UID: types.UID(name + "-uid"), Namespace: l.c.ns, Labels: d.Spec.Template.Labels, OwnerReferences: ref31("ReplicaSet", "rs", "rs-uid")}, Spec: d.Spec.Template.Spec}
	must31(l.t, l.base.Create(bg31, pod))
}
func (l *lab31) evict(ctx context.Context, b client.Client, sub string, obj client.Object, body client.Object, opts ...client.SubResourceCreateOption) error {
	l.evictions++
	ev := body.(*p.Eviction)
	x := ev.DeleteOptions.Preconditions
	l.decision("REVOKED", "pending")
	if sub != "eviction" || *x.UID != obj.GetUID() || *x.ResourceVersion != obj.GetResourceVersion() {
		l.t.Fatal("unbound eviction")
	}
	if err := l.fault("evict"); err != nil {
		return err
	}
	return b.Delete(ctx, obj, client.Preconditions(*x))
}
func new31(t *testing.T) *lab31 {
	l := &lab31{t: t, now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), faults: map[string][]int{}}
	_, key, err := ed25519.GenerateKey(nil)
	must31(t, err)
	l.key = key
	c := &control31{ns: "lab", name: "assessment", work: "target", image: "test/app@sha256:" + strings.Repeat("a", 64), backend: "B", clock: func() time.Time { return l.now }, http: l}
	l.c = c
	ss := runtime.NewScheme()
	must31(t, scheme.AddToScheme(ss))
	must31(t, v.AddToScheme(ss))
	a := &v.ArtifactTrustAssessment{ObjectMeta: m.ObjectMeta{Name: c.name, Namespace: c.ns, Generation: 1, UID: "ata-uid"}, Spec: v.ArtifactTrustAssessmentSpec{ArtifactRef: c.image, Workload: v.WorkloadRef{Kind: "Deployment", Namespace: c.ns, Name: c.work}, Sources: []v.SourceSpec{{Type: v.SourceTypeControlledEvidence, DegradedCeiling: m.Duration{Duration: 12 * time.Second}, UntrustedCeiling: m.Duration{Duration: 24 * time.Second}}}, EnforcementPolicy: v.EnforcementPolicy{OnRevoked: v.ActionEvict, OnUntrusted: v.ActionQuarantine, OnDegraded: v.ActionQuarantine}}}
	selector := map[string]string{target31: c.work}
	n := int32(0)
	d := &apps.Deployment{ObjectMeta: m.ObjectMeta{Name: c.work, Namespace: c.ns, Generation: 1, UID: "work-uid"}, Spec: apps.DeploymentSpec{Replicas: &n, Selector: &m.LabelSelector{MatchLabels: selector}, Template: core.PodTemplateSpec{ObjectMeta: m.ObjectMeta{Labels: selector}, Spec: core.PodSpec{Containers: []core.Container{{Name: "app", Image: c.image}}}}}}
	cm := &core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: ControlledEvidenceConfigMap, Namespace: c.ns}, Data: map[string]string{"baseURL": "http://source.invalid", "trustedPublicKeyB64": base64.StdEncoding.EncodeToString(l.key.Public().(ed25519.PublicKey))}}
	l.base = fake.NewClientBuilder().WithScheme(ss).WithStatusSubresource(a).WithObjects(a, d, cm).Build()
	c.Client = interceptor.NewClient(l.base, interceptor.Funcs{
		Create: func(ctx context.Context, b client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if err := l.fault(obj.GetName()); err != nil {
				return err
			}
			obj.SetUID(types.UID(obj.GetName() + "-uid"))
			if l.fault("race") != nil {
				obj.SetLabels(nil)
				must31(t, b.Create(ctx, obj, opts...))
				return ae.NewAlreadyExists(schema.GroupResource{Resource: "test"}, obj.GetName())
			}
			return b.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, b client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := l.fault(obj.GetName()); err != nil {
				return err
			}
			return b.Update(ctx, obj, opts...)
		},
		Patch: func(ctx context.Context, b client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			raw, err := patch.Data(obj)
			must31(t, err)
			if !bytes.Contains(raw, []byte("resourceVersion")) {
				t.Fatal("scale missing RV")
			}
			if err := l.fault("scale"); err != nil {
				return err
			}
			return b.Patch(ctx, obj, patch, opts...)
		},
		SubResourceCreate: l.evict,
		SubResourceUpdate: func(ctx context.Context, b client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if err := l.fault("status"); err != nil {
				return err
			}
			return b.Status().Update(ctx, obj, opts...)
		},
	})
	l.next("trusted", 1)
	return l
}
func TestTRG31Lease(t *testing.T) {
	l := new31(t)
	l.must()
	first := l.decision("TRUSTED", "applied")
	l.now = l.now.Add(11 * time.Second)
	l.reboot()
	l.must()
	if !reflect.DeepEqual(first, l.decision("TRUSTED", "applied")) {
		t.Fatal("lease extended")
	}
	l.now = l.now.Add(time.Second)
	l.fail()
	l.decision("Unknown", "applied")
	l.reboot()
	l.fail()
	l.decision("Unknown", "applied")
	l.next("trusted", 2)
	l.must()
	l.decision("TRUSTED", "applied")
}
func TestTRG31BadEvidence(t *testing.T) {
	for _, kind := range []string{"subject", "signature", "future", "zero", "old", "source", "pin", "unsupported", "foreignDigest"} {
		t.Run(kind, func(t *testing.T) {
			l := new31(t)
			switch kind {
			case "subject":
				l.issue("other", "trusted", 1, l.now)
			case "signature":
				l.wire = bytes.Replace(l.wire, []byte("\"signature_b64\":\""), []byte("\"signature_b64\":\"AA"), 1)
			case "future":
				l.issue(l.c.image, "trusted", 1, l.now.Add(time.Second))
			case "zero":
				l.issue(l.c.image, "trusted", 0, l.now)
			case "old":
				l.issue(l.c.image, "trusted", 1, l.now.Add(-time.Hour))
				l.must()
				l.decision("UNTRUSTED", "applied")
				return
			case "source":
				l.faults["source"] = []int{503}
			case "pin":
				var cm core.ConfigMap
				l.get(ControlledEvidenceConfigMap, &cm)
				cm.Data["trustedPublicKeyB64"] = "bad"
				must31(t, l.base.Update(bg31, &cm))
			case "unsupported":
				l.issue(l.c.image, "unknown", 1, l.now)
			case "foreignDigest":
				l.wire = bytes.Replace(l.wire, []byte("\"payload_sha256\":\""), []byte("\"payload_sha256\":\"00"), 1)
			}
			l.fail()
			l.decision("Unknown", "applied")
		})
	}
}
func TestTRG31FaultsRebootAndReplacement(t *testing.T) {
	l := new31(t)
	l.must()
	l.scale(1)
	l.pod("initial")
	l.next("revoked", 2)
	l.faults["scale"] = []int{503, 503, 429, 409}
	l.faults["evict"] = []int{429, 503, 409}
	for i := 0; i < 7; i++ {
		l.fail()
		l.reboot()
		l.decision("REVOKED", "failed")
	}
	l.must()
	l.decision("REVOKED", "applied")
	if l.evictions != 4 {
		t.Fatal(l.evictions)
	}
	l.pod("replacement")
	l.scale(1)
	l.must()
	if l.evictions != 5 {
		t.Fatal("no retry on unchanged state")
	}
}
func TestTRG31WriteBarriers(t *testing.T) {
	for _, kind := range []string{channel31, anchor31, "status"} {
		t.Run(kind, func(t *testing.T) {
			l := new31(t)
			l.must()
			l.scale(1)
			l.pod("one")
			l.next("revoked", 2)
			l.faults[kind] = []int{409}
			l.fail()
			if kind != "status" && l.evictions != 0 {
				t.Fatal("acted before durable decision")
			}
			if kind == "status" && l.evictions != 1 {
				t.Fatal("failed status hid action")
			}
			l.reboot()
			l.must()
			l.decision("REVOKED", "applied")
			var a v.ArtifactTrustAssessment
			l.get(l.c.name, &a)
			if a.Status.TrustState != v.TrustStateRevoked || l.evictions != 1 {
				t.Fatal("missing convergence")
			}
		})
	}
}
func TestTRG31ReplayAndRecovery(t *testing.T) {
	l := new31(t)
	l.must()
	old := l.wire
	l.next("revoked", 2)
	l.must()
	ref := l.decision("REVOKED", "applied")
	l.reboot()
	l.wire = old
	l.fail()
	l.next("trusted", 2)
	l.fail()
	if !reflect.DeepEqual(ref, l.decision("REVOKED", "applied")) {
		t.Fatal("rollback")
	}
	var cm core.ConfigMap
	l.get(channel31, &cm)
	must31(t, l.base.Delete(bg31, &cm))
	l.reboot()
	l.fail()
	l.decision("REVOKED", "applied")
	l.next("trusted", 3)
	l.must()
	l.decision("TRUSTED", "applied")
	if err := l.base.Get(bg31, l.c.key("trustgap-quarantine-target"), &netv1.NetworkPolicy{}); !ae.IsNotFound(err) {
		t.Fatal("release failed")
	}
}
func TestTRG31Policy(t *testing.T) {
	for _, kind := range []string{"missing", "drift", "alien", "race", "conflict"} {
		t.Run(kind, func(t *testing.T) {
			l := new31(t)
			l.must()
			l.next("revoked", 2)
			if kind == "race" {
				l.faults["race"] = []int{409}
				l.fail()
				l.decision("REVOKED", "failed")
				return
			}
			l.must()
			var np netv1.NetworkPolicy
			l.get("trustgap-quarantine-target", &np)
			if kind == "missing" {
				must31(t, l.base.Delete(bg31, &np))
			} else {
				if kind == "alien" {
					np.OwnerReferences[0].UID = "other"
				}
				np.Spec.PodSelector.MatchLabels[target31] = "wrong"
				must31(t, l.base.Update(bg31, &np))
			}
			if kind == "alien" {
				l.fail()
				l.next("trusted", 3)
				l.fail()
				var got netv1.NetworkPolicy
				l.get(np.Name, &got)
				if got.ResourceVersion != np.ResourceVersion {
					t.Fatal("modified foreign policy")
				}
				return
			}
			if kind == "conflict" {
				l.faults[np.Name] = []int{409}
				l.fail()
			}
			l.must()
			var got netv1.NetworkPolicy
			l.get(np.Name, &got)
			if got.Spec.PodSelector.MatchLabels[target31] != l.c.work {
				t.Fatal("drift not repaired")
			}
		})
	}
}
func TestTRG31RefuseIdentity(t *testing.T) {
	for _, what := range []string{"ata", "work", "image", "selector", "spec", "pod", "set", "anchor", "public", "clock", "bootstrap"} {
		t.Run(what, func(t *testing.T) {
			l := new31(t)
			if what == "bootstrap" {
				l.scale(1)
				l.fail()
				return
			}
			l.must()
			l.scale(1)
			l.pod("app")
			var a v.ArtifactTrustAssessment
			l.get(l.c.name, &a)
			var d apps.Deployment
			l.get(l.c.work, &d)
			switch what {
			case "ata":
				must31(t, l.base.Delete(bg31, &a))
				a.ResourceVersion = ""
				a.UID = "another"
				must31(t, l.base.Create(bg31, &a))
			case "work":
				must31(t, l.base.Delete(bg31, &d))
				d.ResourceVersion = ""
				d.UID = "another"
				must31(t, l.base.Create(bg31, &d))
			case "image":
				d.Spec.Template.Spec.Containers[0].Image = "foreign"
				must31(t, l.base.Update(bg31, &d))
			case "selector":
				d.Spec.Selector.MatchLabels = nil
				must31(t, l.base.Update(bg31, &d))
			case "spec":
				d.Spec.Template.Spec.Containers[0].Command = []string{"changed"}
				must31(t, l.base.Update(bg31, &d))
			case "pod":
				var p core.Pod
				l.get("app", &p)
				p.OwnerReferences[0].UID = "other"
				must31(t, l.base.Update(bg31, &p))
			case "set":
				var s apps.ReplicaSet
				l.get("rs", &s)
				s.OwnerReferences[0].UID = "other"
				must31(t, l.base.Update(bg31, &s))
			case "anchor":
				var cm core.ConfigMap
				l.get(anchor31, &cm)
				must31(t, l.base.Delete(bg31, &cm))
			case "public":
				var cm core.ConfigMap
				l.get(channel31, &cm)
				cm.Data["generation"] = "999"
				must31(t, l.base.Update(bg31, &cm))
			case "clock":
				l.now = l.now.Add(-time.Minute)
			}
			l.next("revoked", 2)
			l.fail()
			if l.evictions > 0 {
				t.Fatal("foreign eviction")
			}
		})
	}
}
func TestTRG31Cilium(t *testing.T) {
	l := new31(t)
	l.c.backend = "C"
	l.c.cilium = true
	l.must()
	l.next("revoked", 2)
	l.must()
	cnp := &u.Unstructured{}
	cnp.SetAPIVersion("cilium.io/v2")
	cnp.SetKind("CiliumNetworkPolicy")
	l.get("trg31-deny-target", cnp)
	for _, key := range []string{"ingressDeny", "egressDeny"} {
		if items, found, err := u.NestedSlice(cnp.Object, "spec", key); !found || err != nil || len(items) != 1 {
			t.Fatal(key)
		}
	}
	cnp.Object["spec"] = map[string]any{}
	must31(t, l.base.Update(bg31, cnp))
	l.must()
	l.next("trusted", 3)
	l.must()
	l.decision("TRUSTED", "applied")
}
func TestTRG31Backoff(t *testing.T) {
	var d time.Duration
	for _, ms := range []int{250, 500, 1000, 2000, 4000, 4000} {
		d = retry31(d, errors.New("fault"))
		if d != time.Duration(ms)*time.Millisecond {
			t.Fatal(d)
		}
	}
	if retry31(d, nil) != time.Second {
		t.Fatal("no periodic check")
	}
}
func TestTRG31GuardContract(t *testing.T) {
	l := new31(t)
	l.must()
	var anchor, channel core.ConfigMap
	var ata v.ArtifactTrustAssessment
	l.get(anchor31, &anchor)
	l.get(channel31, &channel)
	l.get(l.c.name, &ata)
	var wire struct {
		Binding                  struct{ AssessmentUID, WorkloadUID, Backend, Image string }
		Generation               uint64
		State                    string
		Issued, Decided, Expires time.Time
		Version                  int64
	}
	must31(t, json.Unmarshal([]byte(anchor.Data["record"]), &wire))
	raw, err := json.Marshal(ata)
	must31(t, err)
	var round v.ArtifactTrustAssessment
	must31(t, json.Unmarshal(raw, &round))
	x := channel.Data
	b := wire.Binding
	if b.AssessmentUID != x["assessmentUID"] || b.WorkloadUID != x["workloadUID"] || b.Backend != x["backend"] || b.Image != x["image"] || wire.State != "TRUSTED" || wire.Generation == 0 || x["generation"] != fmt.Sprint(wire.Generation) || wire.Version < 1 || wire.Decided.Before(wire.Issued) || !wire.Expires.After(l.now) || wire.Expires.Sub(wire.Issued) > 12*time.Second || wire.Decided.UTC().Format(time.RFC3339Nano) != x["decidedAt"] || wire.Expires.UTC().Format(time.RFC3339Nano) != x["expiresAt"] {
		t.Fatal("guard wire contract")
	}
	if round.Status.TrustState != v.TrustStateTrusted || round.Generation != round.Status.ObservedGeneration || len(round.Status.Conditions) != 1 {
		t.Fatal("status mismatch")
	}
	cond := round.Status.Conditions[0]
	if cond.Type != "TRG31Applied" || cond.Status != m.ConditionTrue || cond.ObservedGeneration != round.Generation || cond.Message != fmt.Sprintf("generation=%d operational=applied", wire.Generation) {
		t.Fatal("guard condition mismatch")
	}
}
func TestTRG31NoSilentRestore(t *testing.T) {
	for _, kind := range []string{"anchor", "both", "channel", "recreate", "version", "time"} {
		t.Run(kind, func(t *testing.T) {
			l := new31(t)
			l.must()
			var anchor, channel core.ConfigMap
			l.get(anchor31, &anchor)
			l.get(channel31, &channel)
			switch kind {
			case "both", "anchor":
				must31(t, l.base.Delete(bg31, &anchor))
				if kind == "both" {
					must31(t, l.base.Delete(bg31, &channel))
				}
			case "channel":
				must31(t, l.base.Delete(bg31, &channel))
			case "recreate":
				var a v.ArtifactTrustAssessment
				l.get(l.c.name, &a)
				must31(t, l.base.Delete(bg31, &a))
				a.ResourceVersion = ""
				a.UID = "new-uid"
				a.Status = v.ArtifactTrustAssessmentStatus{}
				must31(t, l.base.Create(bg31, &a))
			case "version":
				l.next("revoked", 2)
				l.must()
				l.next("trusted", 1)
			case "time":
				l.next("revoked", 2)
				l.must()
				l.issue(l.c.image, "trusted", 3, l.now.Add(-time.Millisecond))
			}
			l.reboot()
			l.fail()
			if kind == "channel" {
				l.decision("Unknown", "applied")
				return
			}
			if kind == "version" || kind == "time" {
				l.decision("REVOKED", "applied")
				return
			}
			var post core.ConfigMap
			err := l.base.Get(bg31, l.c.key(channel31), &post)
			if kind == "both" {
				if !ae.IsNotFound(err) {
					t.Fatal("unwarranted bootstrap")
				}
				return
			}
			must31(t, err)
			if post.ResourceVersion != channel.ResourceVersion {
				t.Fatal("rewrote stale grant")
			}
		})
	}
}
func TestTRG31PolicyUID(t *testing.T) {
	l := new31(t)
	l.must()
	l.next("revoked", 2)
	l.must()
	var np netv1.NetworkPolicy
	l.get("trustgap-quarantine-target", &np)
	must31(t, l.base.Delete(bg31, &np))
	np.ResourceVersion = ""
	np.UID = "other-uid"
	must31(t, l.base.Create(bg31, &np))
	l.reboot()
	l.fail()
	l.next("trusted", 3)
	l.fail()
	var got netv1.NetworkPolicy
	l.get(np.Name, &got)
	if got.UID != np.UID || got.ResourceVersion != np.ResourceVersion {
		t.Fatal("foreign policy changed")
	}
}

// Exercise the exact quarantine create path (not just eviction or source faults).
func TestTRG31QuarantineCreateOutage(t *testing.T) {
	for _, codes := range [][]int{{503}, {503, 503, 429, 409}, {503, 503, 503, 503, 503, 503, 503, 503}} {
		t.Run(fmt.Sprintf("failures-%d", len(codes)), func(t *testing.T) {
			l := new31(t)
			var a v.ArtifactTrustAssessment
			l.get(l.c.name, &a)
			a.Spec.EnforcementPolicy.OnRevoked = v.ActionQuarantine
			must31(t, l.base.Update(bg31, &a))
			l.must()
			l.scale(1)
			l.pod("subject")
			l.next("revoked", 2)
			const np = "trustgap-quarantine-target"
			l.faults[np] = codes
			for i, code := range codes {
				l.fail()
				if l.decision("REVOKED", "failed")["generation"] != "2" {
					t.Fatal("wrong generation")
				}
				if !ae.IsNotFound(l.base.Get(bg31, l.c.key(np), &netv1.NetworkPolicy{})) {
					t.Fatal("unexpected object")
				}
				l.get(l.c.name, &a)
				if a.Status.TrustState != v.TrustStateRevoked || len(a.Status.Conditions) != 1 || a.Status.Conditions[0].Status != m.ConditionFalse {
					t.Fatal("silent failure")
				}
				t.Logf("step=%d injected=%d state=REVOKED gen=2 operational=failed policy=absent", i+1, code)
				l.reboot()
			}
			l.must()
			if l.decision("REVOKED", "applied")["generation"] != "2" {
				t.Fatal("unexpected transition")
			}
			var p netv1.NetworkPolicy
			l.get(np, &p)
			if p.Spec.PodSelector.MatchLabels[target31] != l.c.work || len(p.Spec.Ingress)+len(p.Spec.Egress) != 0 || len(p.Spec.PolicyTypes) != 2 || len(p.OwnerReferences) != 1 || p.OwnerReferences[0].UID != a.UID || p.UID == "" {
				t.Fatal("deny missing")
			}
			l.must()
			var q netv1.NetworkPolicy
			l.get(np, &q)
			if q.ResourceVersion != p.ResourceVersion || q.UID != p.UID || l.evictions != 0 {
				t.Fatal("non-idempotent")
			}
			t.Logf("step=%d recovered gen=2 operational=applied owned=true stable=true", len(codes)+1)
		})
	}
}
