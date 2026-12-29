// Isolated controller unit test. No network, server, credentials or running cluster.
package controller

import (
	"context"
	api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/enforcement"
	apps "k8s.io/api/apps/v1"
	v "k8s.io/api/core/v1"
	net "k8s.io/api/networking/v1"
	apierr "k8s.io/apimachinery/pkg/api/errors"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"strings"
	"testing"
	"time"
)

type stubSigner struct{ n int }

func (s *stubSigner) Run(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
	if name != "cosign" {
		panic(name)
	}
	s.n++
	return []byte("[{\"optional\":{\"Subject\":\"control\"}}]"), nil, nil
}

type fault struct {
	client.Client
	posts, fail int
}

func (c *fault) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if _, ok := obj.(*net.NetworkPolicy); ok {
		c.posts++
		if c.posts <= c.fail {
			return apierr.NewServiceUnavailable("test: before persistence")
		}
	}
	return c.Client.Create(ctx, obj, opts...)
}

func TestTransitionContract(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		fail                    int
		collision, variant      bool
		wantPosts, wantWarnings int
		wantSelection           bool
	}{
		{"clean", 0, false, false, 1, 0, true},
		{"one503", 1, false, false, 1, 1, false},
		{"unrelated_existing", 0, true, false, 1, 0, false},
		{"guard_clean", 0, false, true, 1, 0, true},
		{"guard_one503", 1, false, true, 2, 0, true},
		{"guard_two503", 2, false, true, 2, 1, false},
		{"guard_collision", 0, true, true, 1, 1, false},
		{"guard_ambiguous", 1, true, true, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(e error) {
				if e != nil {
					t.Fatal(e)
				}
			}
			ctx := context.Background()
			s := runtime.NewScheme()
			check(scheme.AddToScheme(s))
			check(api.AddToScheme(s))
			meta := func(n string) m.ObjectMeta {
				return m.ObjectMeta{Namespace: "trial", Name: n, UID: types.UID(n), Generation: 1}
			}
			d := &apps.Deployment{ObjectMeta: meta("w")}
			d.Spec.Selector = &m.LabelSelector{MatchLabels: map[string]string{"app": "service"}}
			p := &v.Pod{ObjectMeta: meta("pod")}
			p.Labels = map[string]string{"app": "service"}
			cm := &v.ConfigMap{ObjectMeta: meta(RevokedIdentitiesConfigMap)}
			a := &api.ArtifactTrustAssessment{ObjectMeta: meta("assessment")}
			a.Spec = api.ArtifactTrustAssessmentSpec{
				ArtifactRef: "example.invalid/app@sha256:" + strings.Repeat("a", 64),
				Criticality: api.CriticalityMedium, SchedulingStrategy: "PeriodicUniform",
				StalenessBudget:   m.Duration{Duration: time.Hour},
				Sources:           []api.SourceSpec{{Type: api.SourceTypeRevocation, DegradedCeiling: m.Duration{Duration: time.Minute}, UntrustedCeiling: m.Duration{Duration: time.Hour}}},
				Workload:          api.WorkloadRef{Kind: "Deployment", Name: d.Name, Namespace: d.Namespace},
				EnforcementPolicy: api.EnforcementPolicy{OnRevoked: api.ActionQuarantine},
			}
			b := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(a).WithObjects(d, p, cm, a)
			npName := "trustgap-quarantine-w"
			if tc.collision {
				other := &net.NetworkPolicy{ObjectMeta: meta(npName)}
				other.Spec.PodSelector.MatchLabels = map[string]string{"app": "unrelated"}
				b = b.WithObjects(other)
			}
			cl := &fault{Client: b.Build(), fail: tc.fail}
			rec := record.NewFakeRecorder(32)
			stub := &stubSigner{}
			r := &ArtifactTrustAssessmentReconciler{Client: cl, Scheme: s, Recorder: rec, CommandRunner: stub}
			if tc.variant {
				r.Enforcer = enforcement.Executor{Client: checkedPolicy{cl}}
			}
			get := func(obj client.Object) { check(cl.Get(ctx, client.ObjectKeyFromObject(obj), obj)) }
			run := func() {
				_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(a)})
				check(err)
				get(a)
			}
			run()
			if a.Status.TrustState != api.TrustStateTrusted || cl.posts != 0 {
				t.Fatal("baseline", a.Status)
			}
			get(cm)
			cm.Data = map[string]string{collector.IdentityKey("control"): "revoked"}
			check(cl.Update(ctx, cm))
			// Advance eligibility, not system time. Each pass must actually read the source.
			for i := 0; i < 3; i++ {
				a.Status.SourceStates[0].LastCheckedAt = m.NewTime(time.Now().Add(-2 * time.Hour))
				check(cl.Status().Update(ctx, a))
				run()
				if a.Status.TrustState != api.TrustStateRevoked || a.Status.CurrentEnforcementAction != api.ActionQuarantine {
					t.Fatal(a.Status)
				}
			}
			get(p)
			if p.Labels["trustgap.io/quarantined"] != "true" || stub.n != 4 {
				t.Fatal(p.Labels, stub.n)
			}
			var np net.NetworkPolicy
			err := cl.Get(ctx, client.ObjectKey{Namespace: d.Namespace, Name: npName}, &np)
			if err != nil && !apierr.IsNotFound(err) {
				t.Fatal(err)
			}
			selected := err == nil && np.Spec.PodSelector.MatchLabels["trustgap.io/quarantined"] == "true" && len(np.Spec.PodSelector.MatchLabels) == 1 && len(np.Spec.PodSelector.MatchExpressions) == 0 && len(np.Spec.PolicyTypes) == 2 && ((np.Spec.PolicyTypes[0] == net.PolicyTypeIngress && np.Spec.PolicyTypes[1] == net.PolicyTypeEgress) || (np.Spec.PolicyTypes[1] == net.PolicyTypeIngress && np.Spec.PolicyTypes[0] == net.PolicyTypeEgress)) && len(np.Spec.Ingress)+len(np.Spec.Egress) == 0
			close(rec.Events)
			warnings := 0
			for e := range rec.Events {
				if strings.Contains(e, "EnforcementFailed") {
					warnings++
				}
			}
			t.Logf("RESULT %s 4 3 REVOKED quarantine %d %d %t %t", tc.name, cl.posts, warnings, err == nil, selected)
			if cl.posts != tc.wantPosts || warnings != tc.wantWarnings || selected != tc.wantSelection {
				t.Fatal("unexpected action sequence")
			}
		})
	}
}
