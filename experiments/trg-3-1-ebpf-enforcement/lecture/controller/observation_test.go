// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
)

func TestTRG31ObservationScope(t *testing.T) {
	t.Setenv("TRG31_NAMESPACE", "lab")
	t.Setenv("TRG31_ASSESSMENT", "ata")
	r := ArtifactTrustAssessmentReconciler{} // no client: any lookup would panic
	for _, key := range []client.ObjectKey{{Namespace: "foreign", Name: "ata"}, {Namespace: "lab", Name: "other"}} {
		if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
			t.Fatal(err)
		}
	}
}
