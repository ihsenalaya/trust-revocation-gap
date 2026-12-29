// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Inject one typed client-side fault only. All other requests hit the
// disposable loopback apiserver. The fault is not an apiserver measurement.
type failCreate31 struct {
	client.Client
	hit   int
	check func()
}

func (f *failCreate31) Create(ctx context.Context, o client.Object, opts ...client.CreateOption) error {
	if _, np := o.(*networking.NetworkPolicy); np && f.hit == 0 {
		f.check()
		f.hit++
		return apierrors.NewServiceUnavailable("test: policy create interrupted")
	}
	return f.Client.Create(ctx, o, opts...)
}

func TestIsolatedBC31(t *testing.T) {
	check := func(ok bool, where string) {
		t.Helper()
		if !ok {
			t.Fatal(where)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(os.Getenv("TRG31_ENVTEST") == "isolated" && os.Getenv("KUBECONFIG") == "/dev/null" && os.Getenv("KUBERNETES_SERVICE_HOST") == "" && os.Getenv("KUBEBUILDER_ASSETS") != "", "isolated runner required")
	existing := false
	env := &envtest.Environment{UseExistingCluster: &existing, BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"), CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	// No GetConfig, kubeconfig loading, current context or external server.
	cfg, err := env.Start()
	if err != nil {
		_ = env.Stop()
		t.Fatal(err)
	}
	defer func() { must(env.Stop()) }()
	target, err := url.Parse(cfg.Host)
	must(err)
	check(target.Scheme == "https" && net.ParseIP(target.Hostname()).IsLoopback() && net.ParseIP(env.ControlPlane.Etcd.URL.Hostname()).IsLoopback(), "nonlocal control plane")
	cfg.Timeout = 3 * time.Second
	cfg.QPS = 40
	cfg.Burst = 60
	ss := runtime.NewScheme()
	must(scheme.AddToScheme(ss))
	must(v.AddToScheme(ss))
	direct, err := client.New(cfg, client.Options{Scheme: ss})
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var nodes core.NodeList
	must(direct.List(ctx, &nodes))
	check(len(nodes.Items) == 0, "unexpected nodes")
	fmt.Println("LOCAL plane=loopback nodes=0 CRD=original")
	for _, mode := range []string{"B", "C"} {
		ns := "integration-b"
		if mode == "C" {
			ns = "integration-c"
		}
		t.Run(mode, func(t *testing.T) {
			check := func(ok bool, what string) {
				t.Helper()
				if !ok {
					t.Fatal(what)
				}
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			obj := func(name string) m.ObjectMeta { return m.ObjectMeta{Namespace: ns, Name: name} }
			image := "localhost/trg31/probe@sha256:" + fmt.Sprintf("%064x", 1)
			pub, key, err := ed25519.GenerateKey(nil)
			must(err)
			b64 := base64.StdEncoding.EncodeToString
			var payload atomic.Value
			issue := func(state string) {
				now := time.Now().UTC()
				statement := map[string]any{"subject": image, "status": state, "version": now.UnixNano(), "issued_at": now.Format(time.RFC3339Nano), "reason": "integration"}
				raw, err := json.Marshal(statement)
				must(err)
				body, err := json.Marshal(map[string]any{"statement": statement, "signature_b64": b64(ed25519.Sign(key, raw)), "signing_key_b64": b64(pub), "payload_b64": b64(raw), "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))})
				must(err)
				payload.Store(body)
			}
			issue("trusted")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/evidence/"+image {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(payload.Load().([]byte))
			}))
			defer server.Close()
			must(direct.Create(ctx, &core.Namespace{ObjectMeta: m.ObjectMeta{Name: ns}}))
			labels := map[string]string{target31: "target", "app.kubernetes.io/name": "target"}
			zero := int32(0)
			dep := &app.Deployment{ObjectMeta: obj("target"), Spec: app.DeploymentSpec{Replicas: &zero, Selector: &m.LabelSelector{MatchLabels: labels}, Template: core.PodTemplateSpec{ObjectMeta: m.ObjectMeta{Labels: labels}, Spec: core.PodSpec{Containers: []core.Container{{Name: "app", Image: image, ImagePullPolicy: core.PullNever}}}}}}
			if mode == "C" {
				dep.Spec.Template.Spec.InitContainers = []core.Container{{Name: "trg31-gate", Image: image, ImagePullPolicy: core.PullNever}}
			}
			must(direct.Create(ctx, dep))
			ata := &v.ArtifactTrustAssessment{ObjectMeta: obj("assessment"), Spec: v.ArtifactTrustAssessmentSpec{
				Workload: v.WorkloadRef{Kind: "Deployment", Name: dep.Name, Namespace: ns}, ArtifactRef: image,
				Criticality: v.CriticalityHigh, SchedulingStrategy: "PeriodicUniform", StalenessBudget: m.Duration{Duration: time.Second},
				Sources:           []v.SourceSpec{{Type: v.SourceTypeControlledEvidence, DegradedCeiling: m.Duration{Duration: 12 * time.Second}, UntrustedCeiling: m.Duration{Duration: 24 * time.Second}}},
				EnforcementPolicy: v.EnforcementPolicy{OnRevoked: v.ActionQuarantine, OnUntrusted: v.ActionQuarantine, OnDegraded: v.ActionQuarantine},
			}}
			must(direct.Create(ctx, ata))
			frozen := true
			must(direct.Create(ctx, &core.ConfigMap{ObjectMeta: obj(ControlledEvidenceConfigMap), Immutable: &frozen, Data: map[string]string{"baseURL": server.URL, "trustedPublicKeyB64": b64(pub)}}))
			makeController := func(cl client.Client) *control31 {
				return &control31{Client: cl, backend: mode, ns: ns, name: ata.Name, work: dep.Name, image: image, clock: time.Now, cilium: false, http: server.Client()}
			}
			cm := func(name string) core.ConfigMap {
				var o core.ConfigMap
				must(direct.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &o))
				return o
			}
			verify := func(phase, state, op string, g uint64) {
				t.Helper()
				pub := cm(channel31)
				anchor := cm(anchor31)
				var record record31
				must(json.Unmarshal([]byte(anchor.Data["record"]), &record))
				check(record.valid() && record.Generation == g && record.State == v.TrustState(state) && record.Binding.WorkloadUID == string(dep.UID) && record.Binding.AssessmentUID == string(ata.UID), "anchor")
				check(hash31(record.data(op)) == hash31(pub.Data) && pub.UID != "" && pub.UID != anchor.UID, "channel")
				if op != "pending" {
					var read v.ArtifactTrustAssessment
					must(direct.Get(ctx, client.ObjectKeyFromObject(ata), &read))
					cond := meta.FindStatusCondition(read.Status.Conditions, "TRG31Applied")
					check(cond != nil && cond.ObservedGeneration == read.Generation && read.Status.TrustState == v.TrustState(state) && read.Status.ObservedGeneration == read.Generation &&
						(cond.Status == m.ConditionTrue) == (op == "applied") && cond.Message == fmt.Sprintf("generation=%d operational=%s", g, op), "ATA status")
				}
				fmt.Printf("LOCAL backend=%s phase=%s generation=%d state=%s operational=%s\n", mode, phase, g, state, op)
			}
			policy := func(exists bool) *networking.NetworkPolicy {
				t.Helper()
				var np networking.NetworkPolicy
				e := direct.Get(ctx, client.ObjectKey{Namespace: ns, Name: "trustgap-quarantine-target"}, &np)
				if !exists {
					check(apierrors.IsNotFound(e), "expected absent policy")
					return nil
				}
				must(e)
				check(np.UID != "" && m.IsControlledBy(&np, ata) && np.Labels["trg31.io/workload"] == string(dep.UID) && len(np.Spec.PolicyTypes) == 2 && len(np.Spec.Ingress)+len(np.Spec.Egress) == 0 && np.Spec.PodSelector.MatchLabels[target31] == "target", "policy identity/spec")
				return &np
			}
			fault := &failCreate31{Client: direct, check: func() { verify("before_create", "REVOKED", "pending", 2); policy(false) }}
			c := makeController(fault)
			must(c.step(ctx))
			verify("initial", "TRUSTED", "applied", 1)
			policy(false)
			issue("revoked")
			err = c.step(ctx)
			check(err != nil && fault.hit == 1 && apierrors.IsServiceUnavailable(err), "injected 503")
			verify("failure503", "REVOKED", "failed", 2)
			policy(false)
			c = makeController(direct)
			must(c.step(ctx))
			verify("resume", "REVOKED", "applied", 2)
			old := policy(true)
			uid, rv := old.UID, old.ResourceVersion
			must(direct.Delete(ctx, old, client.Preconditions{UID: &uid, ResourceVersion: &rv}))
			policy(false)
			must(c.step(ctx))
			verify("repair_deleted", "REVOKED", "applied", 2)
			repaired := policy(true)
			check(repaired.UID != uid, "policy UID unchanged")
			must(c.step(ctx))
			check(policy(true).UID == repaired.UID, "idempotence")
			issue("trusted")
			must(c.step(ctx))
			verify("fresh_grant", "TRUSTED", "applied", 3)
			policy(false)
			var got app.Deployment
			must(direct.Get(ctx, client.ObjectKeyFromObject(dep), &got))
			check(*got.Spec.Replicas == 0 && got.UID == dep.UID, "unexpected scale")
			var pods core.PodList
			must(direct.List(ctx, &pods, client.InNamespace(ns)))
			check(len(pods.Items) == 0, "unexpected pods")
		})
	}
}
