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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// fakeCommandRunner and fakeHTTPDoer stand in for the real cosign/syft/OSV
// calls the collectors would otherwise make. This is exactly the boundary
// the mission's rule permits fakes at ("mock/stub/fake... permitted only in
// unit tests of the code, never in the measurement path") — the real
// controller wiring in cmd/main.go never sets these fields, so production
// always uses the genuine collector.ExecRunner / http.DefaultClient.
type fakeCommandRunner struct{}

func (fakeCommandRunner) Run(_ context.Context, _ string, _ ...string) ([]byte, []byte, error) {
	// Shaped like a real `cosign verify --output json` success response.
	return []byte(`[{"critical":{},"optional":{"Subject":"https://github.com/o/r/.github/workflows/release.yml@refs/heads/main","Issuer":"https://token.actions.githubusercontent.com"}}]`), nil, nil
}

const validDigest = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

var _ = Describe("ArtifactTrustAssessment Controller", func() {
	Context("When reconciling a resource with a single Signature source that verifies", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		typeNamespacedName := types.NamespacedName{
			Name:      resourceName,
			Namespace: "default",
		}

		BeforeEach(func() {
			By("creating a schema-valid custom resource for the Kind ArtifactTrustAssessment")
			artifacttrustassessment := &trustv1alpha1.ArtifactTrustAssessment{}
			err := k8sClient.Get(ctx, typeNamespacedName, artifacttrustassessment)
			if err != nil && errors.IsNotFound(err) {
				resource := &trustv1alpha1.ArtifactTrustAssessment{
					ObjectMeta: metav1.ObjectMeta{
						Name:      resourceName,
						Namespace: "default",
					},
					Spec: trustv1alpha1.ArtifactTrustAssessmentSpec{
						ArtifactRef:     "ghcr.io/example/app@sha256:" + validDigest,
						Criticality:     trustv1alpha1.CriticalityMedium,
						StalenessBudget: metav1.Duration{Duration: 5 * time.Minute},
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
						Workload: trustv1alpha1.WorkloadRef{
							Kind:      "Deployment",
							Name:      "example-app",
							Namespace: "default",
						},
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			resource := &trustv1alpha1.ArtifactTrustAssessment{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance ArtifactTrustAssessment")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})

		It("computes CT(a,t)=TRUSTED and records the transition's binding source and evidence age", func() {
			By("Reconciling the created resource")
			controllerReconciler := &ArtifactTrustAssessmentReconciler{
				Client:        k8sClient,
				Scheme:        k8sClient.Scheme(),
				Recorder:      record.NewFakeRecorder(10),
				CommandRunner: fakeCommandRunner{},
			}

			_, err := controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			var updated trustv1alpha1.ArtifactTrustAssessment
			Expect(k8sClient.Get(ctx, typeNamespacedName, &updated)).To(Succeed())

			Expect(updated.Status.TrustState).To(Equal(trustv1alpha1.TrustStateTrusted))
			Expect(updated.Status.SourceStates).To(HaveLen(1))
			Expect(updated.Status.SourceStates[0].Type).To(Equal(trustv1alpha1.SourceTypeSignature))
			Expect(updated.Status.SourceStates[0].State).To(Equal(trustv1alpha1.ChainStateValue("TRUSTED")))
			Expect(updated.Status.SourceStates[0].Observed).To(BeTrue())

			Expect(updated.Status.LastTransition).NotTo(BeNil())
			Expect(updated.Status.LastTransition.From).To(Equal(trustv1alpha1.TrustStateUnknown))
			Expect(updated.Status.LastTransition.To).To(Equal(trustv1alpha1.TrustStateTrusted))
			Expect(updated.Status.LastTransition.BindingSource).To(Equal(trustv1alpha1.SourceTypeSignature))

			// TRUSTED has no configurable enforcement action by design
			// (internal/policy.Decide) — nothing should have been applied.
			Expect(updated.Status.CurrentEnforcementAction).To(BeEmpty())
		})
	})
})
