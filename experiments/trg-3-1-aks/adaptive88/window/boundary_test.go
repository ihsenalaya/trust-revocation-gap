// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"testing"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Local integration only. Keep the actual serialized last-check timestamp,
// signatures and scheduling loop. No fabricated prior reading or API clock.
func TestAdaptive88WindowSigned(t *testing.T) {
	for _, budget := range []int{120, 180} {
		for _, ns := range []string{"trg31-hc-a"} {
			p, e := hcParse(hcTestPlan(ns, "r05", budget))
			must31(t, e)
			for _, i := range []int{11} {
				x := p.Targets[i]
				l := new31(t)
				var a v.ArtifactTrustAssessment
				var d apps.Deployment
				var cfg core.ConfigMap
				l.get(l.c.name, &a)
				l.get(l.c.work, &d)
				l.get(ControlledEvidenceConfigMap, &cfg)
				a.Namespace, a.Name = ns, x.Assessment
				a.Spec.Workload.Namespace, a.Spec.Workload.Name = ns, x.Workload
				a.Spec.ArtifactRef = x.Image
				a.Spec.Criticality = x.Class
				a.Spec.SchedulingStrategy = p.Strategy
				a.Spec.StalenessBudget = m.Duration{Duration: time.Duration(p.Tau) * time.Second}
				a.Spec.Sources[0].DegradedCeiling = m.Duration{Duration: time.Duration(x.Degraded) * time.Second}
				a.Spec.Sources[0].UntrustedCeiling = m.Duration{Duration: 120 * time.Second}
				a.Spec.EnforcementPolicy = v.EnforcementPolicy{OnRevoked: v.ActionAudit, OnDegraded: v.ActionAudit, OnUntrusted: v.ActionAudit}
				d.Namespace, d.Name = ns, x.Workload
				d.Spec.Template.Spec.Containers[0].Image = x.Image
				cfg.Namespace, cfg.Name, cfg.UID = ns, ControlledEvidenceConfigMap+"-r05", "cfg"
				cfg.Labels = map[string]string{"trg.campaign/id": "trg31-hc", "trg31.io/rank": "r05"}
				cfg.Data["baseURL"] = "http://127.0.0.1:18773"
				yes := true
				cfg.Immutable = &yes
				api := fake.NewClientBuilder().WithScheme(l.base.Scheme()).WithStatusSubresource(&v.ArtifactTrustAssessment{}).WithObjects(&a, &d, &cfg).Build()
				l.c.image = x.Image
				l.issue(x.Image, "trusted", 1, time.Now().Add(-time.Second))
				w := makeWorker(p, i, "B", false, api, api.Scheme(), l, paced(p.Gap()), time.Now)
				first := w.execute(bg31, dispatchMany{id: "offline-first"})
				must31(t, first.err)
				if first.next != p.Period(i) || first.calls != 1 {
					t.Fatal("cache and queue disagree", i, first.next, p.Period(i), first.calls)
				}
				var saved v.ArtifactTrustAssessment
				must31(t, api.Get(bg31, client.ObjectKeyFromObject(&a), &saved))
				if saved.Status.TrustState != v.TrustStateTrusted {
					t.Fatal("signature not accepted")
				}
				due := saved.Status.SourceStates[0].LastCheckedAt.Time.Add(p.Period(i))
				time.Sleep(time.Until(due) - 450*time.Millisecond)
				// Without the trusted queue anchor the 1 s floor still applies.
				baseline := w.execute(bg31, dispatchMany{id: "unanchored"})
				must31(t, baseline.err)
				if baseline.calls != 0 || baseline.next != time.Second {
					t.Fatal("baseline did not preserve the 1 s floor")
				}
				start := time.Now()
				early := w.execute(bg31, dispatchMany{id: "early", begin: start})
				must31(t, early.err)
				if early.calls != 0 || early.next <= 0 || early.next >= time.Second {
					t.Fatal("cache bypassed or delay not shortened", early.calls, early.next)
				}
				if delta := start.Add(early.next).Sub(due); delta.Abs() > time.Millisecond {
					t.Fatal("scheduled at a different deadline", delta)
				}
				time.Sleep(time.Until(due) + time.Millisecond)
				again := w.execute(bg31, dispatchMany{id: "on-time", begin: time.Now()})
				must31(t, again.err)
				if again.calls != 1 || again.next != first.next {
					t.Fatal("incorrect source request count or interval", again.calls, again.next)
				}
				t.Logf("budget=%d old_floor=%s anchored=%s cache_GET=%d on_time_GET=%d period=%s",
					budget, baseline.next, early.next, early.calls, again.calls, again.next)
			}
		}
	}
}
