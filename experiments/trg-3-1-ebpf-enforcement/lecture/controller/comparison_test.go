// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"io"
	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"net/http"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"strings"
	"testing"
	"time"
)

type signedFeed31 struct{ body string }

func (f *signedFeed31) Do(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}
func TestTRG31Equivalence(t *testing.T) {
	image := "example.invalid/app@sha256:" + strings.Repeat("c", 64)
	for k, x := range map[string]string{"NAMESPACE": "lab", "ASSESSMENT": "ata", "WORKLOAD": "target", "IMAGE": image, "BACKEND": "A"} {
		t.Setenv("TRG31_"+k, x)
	}
	ss := runtime.NewScheme()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(scheme.AddToScheme(ss))
	check(v.AddToScheme(ss))
	pub, priv, err := ed25519.GenerateKey(nil)
	check(err)
	b64 := base64.StdEncoding.EncodeToString
	cfg := &core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: ControlledEvidenceConfigMap, Namespace: "lab"}, Data: map[string]string{"baseURL": "http://source.invalid", "trustedPublicKeyB64": b64(pub)}}
	a := &v.ArtifactTrustAssessment{ObjectMeta: m.ObjectMeta{Name: "ata", Namespace: "lab", UID: "ata-uid", Generation: 1}, Spec: v.ArtifactTrustAssessmentSpec{
		Workload: v.WorkloadRef{Kind: "Deployment", Name: "target", Namespace: "lab"}, ArtifactRef: image,
		EnforcementPolicy: v.EnforcementPolicy{OnRevoked: v.ActionEvict}, StalenessBudget: m.Duration{Duration: time.Nanosecond},
		Sources: []v.SourceSpec{{Type: v.SourceTypeControlledEvidence, DegradedCeiling: m.Duration{Duration: 12 * time.Second}, UntrustedCeiling: m.Duration{Duration: 24 * time.Second}}},
	}}
	replicas := int32(1)
	d := &app.Deployment{ObjectMeta: m.ObjectMeta{Name: "target", Namespace: "lab", UID: "deployment-uid"}, Spec: app.DeploymentSpec{Replicas: &replicas, Selector: &m.LabelSelector{MatchLabels: map[string]string{"app": "target"}}}}
	b := fake.NewClientBuilder().WithScheme(ss).WithStatusSubresource(a).WithObjects(cfg, d, a).Build()
	feed := &signedFeed31{}
	r := ArtifactTrustAssessmentReconciler{Client: b, HTTPClient: feed, Recorder: record.NewFakeRecorder(20)}
	for i, status := range []string{"trusted", "revoked", "revoked", "trusted"} {
		claim := map[string]any{"status": status, "subject": image, "version": i + 1, "issued_at": time.Now().UTC().Format(time.RFC3339Nano), "reason": "fixture"}
		data, _ := json.Marshal(claim)
		raw, _ := json.Marshal(map[string]any{"statement": claim, "signature_b64": b64(ed25519.Sign(priv, data)), "signing_key_b64": b64(pub), "payload_b64": b64(data), "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(data))})
		feed.body = string(raw)
		_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(a)})
		check(err)
		check(b.Get(context.Background(), client.ObjectKeyFromObject(a), a))
		check(b.Get(context.Background(), client.ObjectKeyFromObject(d), d))
		if a.Status.TrustState != v.TrustState(strings.ToUpper(status)) || i > 0 && *d.Spec.Replicas != 0 {
			t.Fatal("state or scale mismatch")
		}
		fmt.Printf("equivalence %d state=%s action=%s replicas=%d\n", i+1, a.Status.TrustState, a.Status.CurrentEnforcementAction, *d.Spec.Replicas)
	}
}
