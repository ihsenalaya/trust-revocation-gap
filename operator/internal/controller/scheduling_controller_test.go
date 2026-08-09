/*
Copyright 2026 Ihsen Alaya.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/scheduling"
)

// countingCommandRunner counts real collector invocations — Phase 4's
// external-cost metric, exercised here directly rather than only through
// the Prometheus counters (which envtest does not scrape).
type countingCommandRunner struct {
	calls int
}

func (c *countingCommandRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
	c.calls++
	return []byte(`[{"critical":{},"optional":{"Subject":"https://github.com/o/r/.github/workflows/release.yml@refs/heads/main","Issuer":"https://token.actions.githubusercontent.com"}}]`), nil, nil
}

func makeSchedulingTestSpec(strategy scheduling.Strategy, workloadName string) trustv1alpha1.ArtifactTrustAssessmentSpec {
	return trustv1alpha1.ArtifactTrustAssessmentSpec{
		ArtifactRef:        "ghcr.io/example/app@sha256:" + validDigest,
		Criticality:        trustv1alpha1.CriticalityMedium,
		StalenessBudget:    metav1.Duration{Duration: time.Hour},
		SchedulingStrategy: string(strategy),
		Sources: []trustv1alpha1.SourceSpec{
			{
				Type:             trustv1alpha1.SourceTypeSignature,
				DegradedCeiling:  metav1.Duration{Duration: 30 * time.Minute},
				UntrustedCeiling: metav1.Duration{Duration: 2 * time.Hour},
			},
		},
		EnforcementPolicy: trustv1alpha1.EnforcementPolicy{
			OnRevoked:   trustv1alpha1.ActionQuarantine,
			OnDegraded:  trustv1alpha1.ActionAudit,
			OnUntrusted: trustv1alpha1.ActionBlockNewReplicas,
		},
		Workload: trustv1alpha1.WorkloadRef{Kind: "Deployment", Name: workloadName, Namespace: "default"},
	}
}

func createTestDeployment(ctx context.Context, name string) *appsv1.Deployment {
	replicas := int32(1)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "c", Image: "busybox:1.36.1"}},
				},
			},
		},
	}
	Expect(k8sClient.Create(ctx, dep)).To(Succeed())
	return dep
}

var _ = Describe("Scheduling strategies (Phase 4)", func() {
	ctx := context.Background()

	It("Adaptive: skips a real recheck when the source was checked recently, and rechecks once its interval elapses", func() {
		const name = "sched-adaptive"
		dep := createTestDeployment(ctx, name+"-workload")
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, dep) })

		resource := &trustv1alpha1.ArtifactTrustAssessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       makeSchedulingTestSpec(scheduling.Adaptive, name+"-workload"),
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

		key := types.NamespacedName{Name: name, Namespace: "default"}
		runner := &countingCommandRunner{}
		r := &ArtifactTrustAssessmentReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: record.NewFakeRecorder(10), CommandRunner: runner,
		}

		By("first reconcile: never observed before, must check")
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1))

		By("second reconcile immediately after: recently checked, Adaptive's interval (well under tau=1h) should skip")
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1), "expected no new real collector call when the source was checked moments ago")

		By("simulating the check interval having elapsed by backdating LastCheckedAt")
		var updated trustv1alpha1.ArtifactTrustAssessment
		Expect(k8sClient.Get(ctx, key, &updated)).To(Succeed())
		for i := range updated.Status.SourceStates {
			updated.Status.SourceStates[i].LastCheckedAt = metav1.NewTime(time.Now().Add(-2 * time.Hour))
		}
		Expect(k8sClient.Status().Update(ctx, &updated)).To(Succeed())

		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(2), "expected a real recheck once the source's due interval had elapsed")
	})

	It("EventDriven: never rechecks on a bare periodic-style reconcile, but does recheck when the workload's Generation changes", func() {
		const name = "sched-eventdriven"
		dep := createTestDeployment(ctx, name+"-workload")
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, dep) })

		resource := &trustv1alpha1.ArtifactTrustAssessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       makeSchedulingTestSpec(scheduling.EventDriven, name+"-workload"),
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

		key := types.NamespacedName{Name: name, Namespace: "default"}
		runner := &countingCommandRunner{}
		r := &ArtifactTrustAssessmentReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: record.NewFakeRecorder(10), CommandRunner: runner,
		}

		By("first reconcile: never observed before, must check regardless of strategy")
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1))

		By("a second reconcile with no workload change must NOT issue a real check under EventDriven")
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1), "EventDriven must not recheck absent a real workload change (model/SCHEDULING_MODEL.md §3)")

		By("changing the workload (bumping its Generation) must trigger a real recheck on the next reconcile")
		var liveDep appsv1.Deployment
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name + "-workload", Namespace: "default"}, &liveDep)).To(Succeed())
		newImage := "busybox:1.36.2"
		liveDep.Spec.Template.Spec.Containers[0].Image = newImage
		Expect(k8sClient.Update(ctx, &liveDep)).To(Succeed())

		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(2), "expected a real recheck once the workload's Generation changed")
	})

	It("NaiveRecheckAll: rechecks every fixed tick (NaiveTickInterval), unlike Adaptive which stretches the interval", func() {
		// "Every cycle" (mission wording) means every fixed tick this
		// strategy uses (scheduling.NaiveTickInterval, 30s) — which is
		// also what RequeueAfter schedules it to in production, so real
		// reconciles are naturally spaced ~30s apart. Calling Reconcile
		// twice back-to-back with no elapsed time is not "two cycles", so
		// this test simulates elapsed ticks the same way the Adaptive
		// test simulates its elapsed interval: by backdating
		// LastCheckedAt, rather than asserting on rapid-fire calls that
		// don't correspond to how this strategy is actually driven.
		const name = "sched-naive"
		dep := createTestDeployment(ctx, name+"-workload")
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, dep) })

		resource := &trustv1alpha1.ArtifactTrustAssessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       makeSchedulingTestSpec(scheduling.NaiveRecheckAll, name+"-workload"),
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

		key := types.NamespacedName{Name: name, Namespace: "default"}
		runner := &countingCommandRunner{}
		r := &ArtifactTrustAssessmentReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: record.NewFakeRecorder(10), CommandRunner: runner,
		}

		By("first reconcile: never observed, must check")
		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1))

		By("immediately again: within the same 30s tick, must skip")
		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1), "expected no recheck within the same NaiveTickInterval")

		By("three simulated ticks later: must recheck every time")
		for i := 2; i <= 4; i++ {
			var updated trustv1alpha1.ArtifactTrustAssessment
			Expect(k8sClient.Get(ctx, key, &updated)).To(Succeed())
			for j := range updated.Status.SourceStates {
				updated.Status.SourceStates[j].LastCheckedAt = metav1.NewTime(time.Now().Add(-scheduling.NaiveTickInterval - time.Second))
			}
			Expect(k8sClient.Status().Update(ctx, &updated)).To(Succeed())

			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			Expect(err).NotTo(HaveOccurred())
			Expect(runner.calls).To(Equal(i), "expected a real recheck once a full tick had elapsed")
		}
	})
})

var _ = Describe("workload-not-found fail-safe", func() {
	It("treats an unresolvable workload as a real change (fail-safe: check rather than silently skip)", func() {
		ctx := context.Background()
		const name = "sched-missing-workload"
		resource := &trustv1alpha1.ArtifactTrustAssessment{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			Spec:       makeSchedulingTestSpec(scheduling.EventDriven, "does-not-exist-"+name),
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

		key := types.NamespacedName{Name: name, Namespace: "default"}
		runner := &countingCommandRunner{}
		r := &ArtifactTrustAssessmentReconciler{
			Client: k8sClient, Scheme: k8sClient.Scheme(), Recorder: record.NewFakeRecorder(10), CommandRunner: runner,
		}

		_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(1))

		_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
		Expect(err).NotTo(HaveOccurred())
		Expect(runner.calls).To(Equal(2), "an unresolvable workload must fail safe to 'always check', never to 'never check'")
	})
})
