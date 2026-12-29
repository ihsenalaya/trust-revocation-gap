// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	adm "k8s.io/api/admission/v1"
	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

type faulty struct {
	client.Client
	faults []error
}

func (f *faulty) Update(ctx context.Context, o client.Object, opts ...client.UpdateOption) error {
	if o.GetName() == anchor(blue) && len(f.faults) > 0 {
		e := f.faults[0]
		f.faults = f.faults[1:]
		return e
	}
	return f.Client.Update(ctx, o, opts...)
}
func sample(t *testing.T, ctx context.Context, c *control, side string) (identity, core.Pod) {
	yes := true
	n := int32(0)
	labels := map[string]string{label: side, "app.kubernetes.io/part-of": "trg31-bg"}
	name := func(s string) m.ObjectMeta { return m.ObjectMeta{Namespace: namespace, Name: s} }
	image := imageA
	if side == green {
		image = imageB
	}
	spec := core.PodSpec{ServiceAccountName: side, AutomountServiceAccountToken: &yes,
		Containers: []core.Container{{Name: "controller", Image: image, ImagePullPolicy: core.PullNever, Command: []string{"/nginx-ingress-controller"},
			Args:         []string{"--validating-webhook=:8443", "--validating-webhook-certificate=/usr/local/certificates/cert", "--validating-webhook-key=/usr/local/certificates/key"},
			VolumeMounts: []core.VolumeMount{{Name: "tls", ReadOnly: true, MountPath: certDir}}}},
		Volumes: []core.Volume{{Name: "tls", VolumeSource: core.VolumeSource{Secret: &core.SecretVolumeSource{SecretName: "tls"}}}}}
	if side == blue {
		spec.Volumes = append(spec.Volumes, core.Volume{Name: "gate", VolumeSource: core.VolumeSource{HostPath: &core.HostPathVolumeSource{Path: gateDir}}})
		spec.InitContainers = []core.Container{{Name: "trg31-gate", Image: c.gate, ImagePullPolicy: core.PullNever, VolumeMounts: []core.VolumeMount{{Name: "gate", ReadOnly: true, MountPath: gateDir}},
			Env: []core.EnvVar{{Name: "POD_UID", ValueFrom: &core.EnvVarSource{FieldRef: &core.ObjectFieldSelector{FieldPath: "metadata.uid"}}}}}}
	}
	d := &app.Deployment{ObjectMeta: name(side), Spec: app.DeploymentSpec{Replicas: &n, Selector: &m.LabelSelector{MatchLabels: labels}, Template: core.PodTemplateSpec{ObjectMeta: m.ObjectMeta{Labels: labels}, Spec: spec}}}
	must(t, c.Create(ctx, d))
	rs := &app.ReplicaSet{ObjectMeta: name(side + "-rs"), Spec: app.ReplicaSetSpec{Selector: d.Spec.Selector, Template: d.Spec.Template, Replicas: &n}}
	rs.OwnerReferences = []m.OwnerReference{{APIVersion: "apps/v1", Kind: "Deployment", Name: side, UID: d.UID, Controller: &yes}}
	must(t, c.Create(ctx, rs))
	p := core.Pod{ObjectMeta: name(side + "-pod"), Spec: rs.Spec.Template.Spec}
	p.Labels = labels
	p.OwnerReferences = []m.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: rs.Name, UID: rs.UID, Controller: &yes}}
	svc := &core.Service{ObjectMeta: name(side + "-validation"), Spec: core.ServiceSpec{Selector: labels, Ports: []core.ServicePort{{Protocol: core.ProtocolTCP, Port: 443, TargetPort: intstr.FromInt(8443)}}}}
	must(t, c.Create(ctx, svc))
	ata := &v.ArtifactTrustAssessment{ObjectMeta: name(side), Spec: v.ArtifactTrustAssessmentSpec{
		Workload: v.WorkloadRef{Kind: "Deployment", Name: side, Namespace: namespace}, ArtifactRef: image,
		Criticality: v.CriticalityHigh, SchedulingStrategy: "PeriodicUniform", StalenessBudget: m.Duration{Duration: time.Second},
		Sources:           []v.SourceSpec{{Type: v.SourceTypeControlledEvidence, DegradedCeiling: m.Duration{Duration: ttl}, UntrustedCeiling: m.Duration{Duration: 2 * ttl}}},
		EnforcementPolicy: v.EnforcementPolicy{OnRevoked: v.ActionQuarantine, OnUntrusted: v.ActionAudit, OnDegraded: v.ActionAudit},
	}}
	must(t, c.Create(ctx, ata))
	return identity{image, string(d.UID), string(ata.UID), string(svc.UID)}, p
}
func TestLoopbackBG(t *testing.T) {
	need(t, os.Getenv("TRG_BG_TEST") == "isolated" && os.Getenv("KUBECONFIG") == "/dev/null" && os.Getenv("KUBERNETES_SERVICE_HOST") == "", "isolation")
	existing := false
	env := &envtest.Environment{UseExistingCluster: &existing, BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"), CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, e := env.Start()
	if e != nil {
		_ = env.Stop()
		t.Fatal(e)
	}
	defer func() { must(t, env.Stop()) }()
	target, e := url.Parse(cfg.Host)
	must(t, e)
	need(t, target.Scheme == "https" && net.ParseIP(target.Hostname()).IsLoopback() && net.ParseIP(env.ControlPlane.Etcd.URL.Hostname()).IsLoopback(), "nonlocal control plane")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, e := direct(cfg)
	must(t, e)
	nodes := &core.NodeList{}
	must(t, cl.List(ctx, nodes))
	need(t, len(nodes.Items) == 0, "unexpected nodes")
	must(t, cl.Create(ctx, &core.Namespace{ObjectMeta: m.ObjectMeta{Name: namespace}}))
	pub, priv, e := ed25519.GenerateKey(nil)
	must(t, e)
	c := &control{Client: cl, key: pub, clock: time.Now, backend: "E", run: "test", a: imageA, b: imageB, gate: "local/gate@sha256:" + strings.Repeat("a", 64), bench: "local/app@sha256:" + strings.Repeat("c", 64)}
	// Allow the newly established CRD to leave its initial API discovery grace period.
	time.Sleep(3 * time.Second)
	a, podA := sample(t, ctx, c, blue)
	b, podB := sample(t, ctx, c, green)
	scope := scope{c.run, namespace, a, b, hash("signed test attestation, no running Pods"), true}
	src, e := issue(scope, "prepare", time.Now(), priv.Seed())
	must(t, e)
	first := src.DeepCopy()
	must(t, cl.Create(ctx, src))
	publish := func(mode string) {
		next, e := issue(scope, mode, time.Now(), priv.Seed())
		must(t, e)
		src.Data = next.Data
		must(t, cl.Update(ctx, src))
	}
	reconcile := func() { must(t, c.step(ctx, blue)); must(t, c.step(ctx, green)) }
	verify := func(phase, state, isolation string) record {
		var chosen record
		for _, side := range []string{blue, green} {
			f, e := c.read(ctx, side)
			must(t, e)
			need(t, confirmed(f, f.old) && f.out.Data["operational"] == "applied", "status or channel divergence")
			if side == blue {
				need(t, string(f.old.State) == state && f.old.Isolation == isolation, "incorrect action")
				chosen = f.old
			} else {
				need(t, f.old.State == v.TrustStateTrusted, "green impacted")
			}
		}
		fmt.Printf("BG_CHECKPOINT %s utc_ns=%d blue=%s green=TRUSTED isolation=%s generation=%d\n", phase, time.Now().UnixNano(), state, isolation, chosen.Generation)
		return chosen
	}
	server := httptest.NewTLSServer(c)
	defer server.Close()
	admit := func(p *core.Pod, allow bool) {
		t.Helper()
		raw, e := json.Marshal(p)
		must(t, e)
		q := &adm.AdmissionRequest{UID: "test-admission", Namespace: namespace, Operation: adm.Create, Object: runtime.RawExtension{Raw: raw}, Resource: m.GroupVersionResource{Version: "v1", Resource: "pods"}, Kind: m.GroupVersionKind{Version: "v1", Kind: "Pod"}}
		q.UserInfo.Username = "system:serviceaccount:kube-system:replicaset-controller"
		wire, e := json.Marshal(adm.AdmissionReview{TypeMeta: m.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"}, Request: q})
		must(t, e)
		resp, e := server.Client().Post(server.URL+"/validate", "application/json", bytes.NewReader(wire))
		must(t, e)
		defer resp.Body.Close()
		var review adm.AdmissionReview
		must(t, json.NewDecoder(resp.Body).Decode(&review))
		need(t, resp.StatusCode == 200 && review.Response != nil && review.Response.UID == q.UID && review.Response.Allowed == allow, "admission mismatch")
	}
	reconcile()
	admit(&podA, true)
	admit(&podB, true)
	verify("initial", "TRUSTED", "open")
	publish("drain")
	broken := *c
	broken.Client = &faulty{cl, []error{apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, anchor(blue), reject), apierrors.NewTooManyRequests("test", 1), apierrors.NewServiceUnavailable("test")}}
	for _, test := range []func(error) bool{apierrors.IsConflict, apierrors.IsTooManyRequests, apierrors.IsServiceUnavailable} {
		need(t, test(broken.step(ctx, blue)), "expected injected write error")
		admit(&podA, false)
	}
	reconcile()
	admit(&podA, false)
	admit(&podB, true)
	withdrawn := verify("withdrawn", "REVOKED", "drain")
	bad := podB.DeepCopy()
	bad.Spec.Containers[0].Image = imageA
	admit(bad, false)
	bad.Spec.Containers[0].Image = "registry.k8s.io/ingress-nginx/controller:v1.12.1"
	admit(bad, false)
	bad = podB.DeepCopy()
	bad.OwnerReferences[0].UID = "other"
	admit(bad, false)
	bad = podB.DeepCopy()
	bad.Spec.Containers[0].Args = nil
	admit(bad, false)
	stale := *c
	stale.clock = func() time.Time { return time.Now().Add(13 * time.Second) }
	q, e := stale.read(ctx, green)
	must(t, e)
	need(t, !stale.allowed(q, stale.clock()), "expired green")
	publish("drain")
	reconcile()
	repeat := verify("repeat", "REVOKED", "drain")
	need(t, repeat.Withdrawn == withdrawn.Withdrawn && repeat.DrainUntil == withdrawn.DrainUntil && repeat.Generation == withdrawn.Generation, "extended exemption")
	publish("full")
	reconcile()
	admit(&podA, false)
	admit(&podB, true)
	full := verify("full", "REVOKED", "full")
	need(t, full.Generation > withdrawn.Generation && full.Withdrawn == withdrawn.Withdrawn && full.DrainUntil == withdrawn.DrainUntil, "shifted withdrawal")
	restart := *c
	restart.Client, e = direct(cfg)
	must(t, e)
	src.Data = first.Data
	must(t, cl.Update(ctx, src))
	must(t, restart.step(ctx, blue))
	admit(&podA, false)
	publish("prepare")
	must(t, restart.step(ctx, blue))
	admit(&podA, false)
	publish("drain")
	must(t, restart.step(ctx, blue))
	must(t, restart.step(ctx, green))
	last := verify("restart", "REVOKED", "full")
	need(t, last.Generation == full.Generation, "rollback")
	var pods core.PodList
	must(t, cl.List(ctx, &pods))
	need(t, len(pods.Items) == 0, "unexpected pod")
	fmt.Println("BG_OK faults=409,429,503 source=controlled nodes=0 pods=0 no_network_effect_claim")
}
