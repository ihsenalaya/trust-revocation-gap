package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
	adm "k8s.io/api/admission/v1"
	apps "k8s.io/api/apps/v1"
	v "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"net/http/httptest"
	"os"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"strings"
	"testing"
	"time"
)

var img = "local/target@sha256:" + strings.Repeat("b", 64)
var gateImage = "local/init@sha256:" + strings.Repeat("c", 64)

type fixture struct {
	p           *v.Pod
	d           *apps.Deployment
	a           *api.ArtifactTrustAssessment
	rs          *apps.ReplicaSet
	pub, anchor *v.ConfigMap
	req         *adm.AdmissionRequest
	g           *guard
}

func fixtureFor(mode string) *fixture {
	f := &fixture{}
	y, n := true, false
	now := time.Now().UTC()
	f.g = &guard{name: "a", work: "w", mode: mode, image: img, gate: gateImage, now: func() time.Time { return now }}
	meta := func(name string) m.ObjectMeta {
		return m.ObjectMeta{Generation: 1, Namespace: ns, Name: name, UID: types.UID(name), ResourceVersion: "5", Labels: map[string]string{label: "w", "trg31.io/manager": "controller31", "trg31.io/workload": "w", "trg31.io/assessment": "a"}}
	}
	owner := func(kind, name string) []m.OwnerReference {
		return []m.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: types.UID(name), Controller: &y}}
	}
	u := int64(10001)
	sec := &v.SecurityContext{RunAsUser: &u, RunAsNonRoot: &y, ReadOnlyRootFilesystem: &y, AllowPrivilegeEscalation: &n, Capabilities: &v.Capabilities{Drop: []v.Capability{"ALL"}}}
	field := func(k, vv string) v.EnvVar {
		return v.EnvVar{Name: k, ValueFrom: &v.EnvVarSource{FieldRef: &v.ObjectFieldSelector{FieldPath: vv}}}
	}
	app := v.Container{Name: "app", Image: img, SecurityContext: sec, VolumeMounts: []v.VolumeMount{{Name: "plan", MountPath: "/plan", ReadOnly: true}}, Env: []v.EnvVar{{Name: "TRG31_ROLE", Value: "target"}, {Name: "TRG31_NAMESPACE", Value: ns}, {Name: "TRG31_HOLD", Value: "1"}, field("POD_UID", "metadata.uid"), field("POD_IP", "status.podIP"), field("NODE_NAME", "spec.nodeName")}}
	s := v.PodSpec{NodeSelector: map[string]string{"trg31.io/eligible": "true"}, ServiceAccountName: "trg31-app", AutomountServiceAccountToken: &n, SecurityContext: &v.PodSecurityContext{SeccompProfile: &v.SeccompProfile{Type: v.SeccompProfileTypeRuntimeDefault}}, Containers: []v.Container{app}, Volumes: []v.Volume{{Name: "plan", VolumeSource: v.VolumeSource{ConfigMap: &v.ConfigMapVolumeSource{LocalObjectReference: v.LocalObjectReference{Name: "trg31-probes"}}}}}}
	if mode == "C" {
		directory := v.HostPathDirectory
		s.InitContainers = []v.Container{{Name: "trg31-gate", Image: gateImage, SecurityContext: sec, Env: []v.EnvVar{field("POD_UID", "metadata.uid")}, VolumeMounts: []v.VolumeMount{{Name: "gate", MountPath: gateDir, ReadOnly: true}}}}
		s.Volumes = append(s.Volumes, v.Volume{Name: "gate", VolumeSource: v.VolumeSource{HostPath: &v.HostPathVolumeSource{Path: gateDir, Type: &directory}}})
	}
	f.p = &v.Pod{ObjectMeta: meta("p"), Spec: s}
	f.p.OwnerReferences = owner("ReplicaSet", "rs")
	tmpl := v.PodTemplateSpec{ObjectMeta: meta("tmpl"), Spec: *s.DeepCopy()}
	f.rs = &apps.ReplicaSet{ObjectMeta: meta("rs"), Spec: apps.ReplicaSetSpec{Template: tmpl}}
	f.rs.OwnerReferences = owner("Deployment", "w")
	f.d = &apps.Deployment{ObjectMeta: meta("w"), Spec: apps.DeploymentSpec{Selector: &m.LabelSelector{MatchLabels: map[string]string{label: "w"}}, Template: *tmpl.DeepCopy()}}
	f.a = &api.ArtifactTrustAssessment{ObjectMeta: meta("a")}
	f.a.Spec.ArtifactRef = img
	f.a.Spec.Workload = api.WorkloadRef{Kind: "Deployment", Namespace: ns, Name: "w"}
	f.a.Status.TrustState = api.TrustStateTrusted
	f.a.Status.ObservedGeneration = 1
	f.a.Status.Conditions = []m.Condition{{Type: "TRG31Applied", Status: m.ConditionTrue, ObservedGeneration: 1, Message: "generation=7 operational=applied"}}
	r := map[string]any{"State": "TRUSTED", "Generation": 7, "Version": 4, "Issued": now, "Decided": now, "Expires": now.Add(8 * time.Second), "Binding": map[string]string{"Backend": mode, "Image": img, "AssessmentUID": "a", "WorkloadUID": "w"}}
	buf, _ := json.Marshal(r)
	f.anchor = &v.ConfigMap{ObjectMeta: meta("trg31-anchor"), Data: map[string]string{"record": string(buf)}}
	f.pub = &v.ConfigMap{ObjectMeta: meta("trg31-decision"), Data: map[string]string{"state": "TRUSTED", "generation": "7", "operational": "applied", "assessmentUID": "a", "workloadUID": "w", "image": img, "backend": mode, "decidedAt": now.Format(time.RFC3339Nano), "expiresAt": now.Add(8 * time.Second).Format(time.RFC3339Nano)}}
	f.req = &adm.AdmissionRequest{UID: "r", Namespace: ns, Kind: m.GroupVersionKind{Version: "v1", Kind: "Pod"}, Resource: m.GroupVersionResource{Version: "v1", Resource: "pods"}, Operation: adm.Create}
	f.req.UserInfo.Username = "system:serviceaccount:kube-system:replicaset-controller"
	return f
}
func (f *fixture) wire() {
	b, _ := json.Marshal(f.p)
	f.req.Object = runtime.RawExtension{Raw: b}
	f.g.read = fake.NewClientBuilder().WithScheme(decoderScheme()).WithObjects(f.rs, f.d, f.a, f.pub, f.anchor).Build()
}
func TestAdmission(t *testing.T) {
	for _, mode := range []string{"B", "C"} {
		f := fixtureFor(mode)
		f.wire()
		if cause := f.g.admit(context.Background(), f.req); cause != "" {
			t.Fatal(mode, cause)
		}
	}
	for name, change := range map[string]func(*fixture){
		"unscheduled-agent": func(f *fixture) { f.p.Spec.NodeSelector = nil },
		"no-gate":           func(f *fixture) { f.p.Spec.InitContainers = nil },
		"wrong-init":        func(f *fixture) { f.p.Spec.InitContainers[0].Image = img },
		"gate-write":        func(f *fixture) { f.p.Spec.InitContainers[0].VolumeMounts[0].ReadOnly = false },
		"foreign-owner":     func(f *fixture) { f.rs.OwnerReferences[0].UID = "x" },
		"forged":            func(f *fixture) { f.req.UserInfo.Username = "other" },
		"unknown":           func(f *fixture) { f.pub.Data["state"] = "Unknown" },
		"revoked":           func(f *fixture) { f.a.Status.TrustState = api.TrustStateRevoked },
		"replay":            func(f *fixture) { f.pub.Data["generation"] = "6" },
		"lost":              func(f *fixture) { f.anchor.Name = "deleted" },
		"stale-status":      func(f *fixture) { f.a.Generation++ },
		"pending":           func(f *fixture) { f.pub.Data["operational"] = "pending" },
		"image":             func(f *fixture) { f.p.Spec.Containers[0].Image = "mutable:latest" },
		"system":            func(f *fixture) { f.req.Namespace = "kube-system" },
		"expired":           func(f *fixture) { f.g.now = func() time.Time { return time.Now().Add(13 * time.Second) } },
		"mutation":          func(f *fixture) { f.req.SubResource = "ephemeralcontainers" },
		"host":              func(f *fixture) { f.p.Spec.HostNetwork = true },
		"init-command":      func(f *fixture) { f.p.Spec.InitContainers[0].Args = []string{"other"} },
		"replacement":       func(f *fixture) { f.p.Name = "other"; f.p.OwnerReferences[0].UID = "former" },
		"missing-label":     func(f *fixture) { delete(f.p.Labels, label) },
		"new-revision":      func(f *fixture) { f.d.Spec.Template.Spec.Containers[0].Image = gateImage },
		"owner-change":      func(f *fixture) { f.pub.Data["workloadUID"] = "replacement" },
	} {
		t.Run(name, func(t *testing.T) {
			f := fixtureFor("C")
			change(f)
			f.wire()
			if f.g.admit(context.Background(), f.req) == "" {
				t.Fatal(name)
			}
		})
	}
}
func TestReceipt(t *testing.T) {
	id := "25fa0c8b-7176-40ff-801a-db584111a3ad"
	dir := t.TempDir()
	if validGate(dir, id, time.Now()) {
		t.Fatal()
	}
	if os.WriteFile(dir+"/"+id, []byte(id+"\n"), 0444) != nil || os.Chmod(dir+"/"+id, 0444) != nil || !validGate(dir, id, time.Now().Add(-time.Second)) || validGate(dir, id, time.Now().Add(time.Second)) {
		t.Fatal()
	}
	if validGate(dir, "../"+id, time.Time{}) {
		t.Fatal()
	}
}
func TestAdmissionHTTP(t *testing.T) {
	f := fixtureFor("C")
	f.wire()
	h := httptest.NewTLSServer(f.g)
	defer h.Close()
	q := adm.AdmissionReview{TypeMeta: m.TypeMeta{Kind: "AdmissionReview", APIVersion: "admission.k8s.io/v1"}, Request: f.req}
	for i := 0; i < 2; i++ {
		if i == 1 {
			f.req.UserInfo.Username = "other"
		}
		x, _ := json.Marshal(q)
		r, e := h.Client().Post(h.URL+"/validate", "application/json", bytes.NewReader(x))
		if e != nil {
			t.Fatal(e)
		}
		var o adm.AdmissionReview
		if e = json.NewDecoder(r.Body).Decode(&o); e != nil || o.Response.UID != "r" || o.Response.Allowed != (i == 0) {
			t.Fatal(e)
		}
		r.Body.Close()
	}
}

type cfg struct{ u, key string }

func (c cfg) Resolve(context.Context) (string, string, error) { return c.u, c.key, nil }
func TestTrustBoundary(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	var body []byte
	server := httptest.NewServer(sourceHandler(img, func() ([]byte, error) { return body, nil }))
	defer server.Close()
	c := collector.ControlledEvidenceCollector{Config: cfg{server.URL, base64.StdEncoding.EncodeToString(pub)}, Client: server.Client()}
	for _, state := range []string{"trusted", "revoked"} {
		v, e := sign(key.Seed(), img, state, time.Now(), 0)
		if e != nil {
			t.Fatal(e)
		}
		body, _ = json.Marshal(v)
		ev, e := c.Collect(context.Background(), img)
		if e != nil || state == "trusted" && ev.Verdict != trust.Trusted || state == "revoked" && ev.Verdict != trust.Revoked {
			t.Fatal(e)
		}
		v.Statement.Reason = "altered"
		body, _ = json.Marshal(v)
		if _, e = c.Collect(context.Background(), img); e == nil {
			t.Fatal("altered")
		}
	}
	if _, e := sign(key.Seed(), img, "trusted", time.Now(), time.Now().Add(time.Second).UnixNano()); e == nil {
		t.Fatal("replay")
	}
}
