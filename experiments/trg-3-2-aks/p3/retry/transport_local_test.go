// SPDX-License-Identifier: Apache-2.0
// Local negative and transport tests only. No listener and no external network.
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func prSubject() (*control31, *frame31) {
	c := &control31{backend: "B", ns: fixNS, work: "pr-17-27", name: "pr-17-27", index: 27, verifyTarget: func(*v.ArtifactTrustAssessment) bool { return true }}
	f := &frame31{}
	f.dep.UID = "dep"
	f.ata.UID = "ata"
	f.desired.Binding = binding31{Backend: "B", AssessmentUID: "ata", WorkloadUID: "dep", Image: "test"}
	f.desired.Generation = 9
	f.desired.State = v.TrustStateRevoked
	f.desired.Action = v.ActionEvict
	f.public = core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: c.p3name(channel31), Namespace: c.ns,
		Labels: c.labels(f), UID: "ch", ResourceVersion: "2"}, Data: f.desired.data("pending")}
	return c, f
}

type prRT struct {
	reply *core.ConfigMap
	calls int
}

func (s *prRT) RoundTrip(q *http.Request) (*http.Response, error) {
	if q.Method != "PUT" || q.URL.Path != "/api/v1/namespaces/trg31-hc-a/configmaps/trg31-decision-pr-17-27" {
		return nil, fmt.Errorf("unexpected path")
	}
	s.calls++
	raw, e := json.Marshal(s.reply)
	if e != nil {
		return nil, e
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: q}, nil
}

func TestPRLocalREST(t *testing.T) {
	c, f := prSubject()
	reply := f.public.DeepCopy()
	reply.Kind = "ConfigMap"
	reply.APIVersion = "v1"
	reply.ResourceVersion = "3"
	reply.Data = f.desired.data("applied")
	rt := &prRT{reply: reply}
	cfg := &rest.Config{Host: "https://unused.invalid", Transport: rt, QPS: -1}
	limiter := flowcontrol.NewTokenBucketRateLimiter(40, 60)
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper { return kubeBudget{limiter, next} })
	sch := runtime.NewScheme()
	if e := core.AddToScheme(sch); e != nil {
		t.Fatal(e)
	}
	g := core.SchemeGroupVersion
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{g})
	mapper.Add(g.WithKind("ConfigMap"), meta.RESTScopeNamespace)
	api, e := client.New(cfg, client.Options{Scheme: sch, Mapper: mapper})
	if e != nil {
		t.Fatal(e)
	}
	c.Client = api
	ctx := context.WithValue(context.Background(), dispatchID{}, "dispatch-27")
	if e := c.save(ctx, f, &f.public, channel31, f.desired.data("applied")); e != nil {
		t.Fatal(e)
	}
	if rt.calls != 1 || f.public.ResourceVersion != "3" || f.public.Data["operational"] != "applied" {
		t.Fatal("unconfirmed")
	}
	if e := c.save(ctx, f, &f.public, channel31, f.desired.data("applied")); e != nil || rt.calls != 1 {
		t.Fatal("no-op")
	}
	reply.ResourceVersion = "4"
	if e := c.save(ctx, f, &f.public, channel31, f.desired.data("failed")); e == nil {
		t.Fatal("changed returned state")
	}
}

type prPolicyTest struct {
	client.Client
	object *netv1.NetworkPolicy
	events string
}

func (s *prPolicyTest) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	s.events += "C"
	return apierrors.NewAlreadyExists(schema.GroupResource{Group: "networking.k8s.io", Resource: "networkpolicies"}, obj.GetName())
}
func (s *prPolicyTest) Get(ctx context.Context, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	s.events += "R"
	s.object.DeepCopyInto(o.(*netv1.NetworkPolicy))
	return nil
}
func (s *prPolicyTest) Update(context.Context, client.Object, ...client.UpdateOption) error {
	s.events += "U"
	return nil
}
func (s *prPolicyTest) Delete(context.Context, client.Object, ...client.DeleteOption) error {
	s.events += "D"
	return nil
}

func TestPRLocalForeign(t *testing.T) {
	c, f := prSubject()
	existing := &netv1.NetworkPolicy{ObjectMeta: c.metadata(f, "trustgap-quarantine-"+c.work)}
	existing.UID = "foreign"
	existing.ResourceVersion = "10"
	existing.OwnerReferences[0].UID = "other"
	for _, prior := range []string{"", "old"} {
		fake := &prPolicyTest{object: existing}
		c.Client = fake
		f.anchor.Annotations = map[string]string{"trg31.io/np-uid": prior}
		if e := c.network(context.Background(), f, false); e == nil {
			t.Fatal("foreign policy accepted")
		}
		expected := "R"
		if prior == "" {
			expected = "CR"
		}
		if fake.events != expected {
			t.Fatal("unexpected foreign mutation", fake.events)
		}
	}
}
