package main

import (
	"encoding/json"
	api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	apps "k8s.io/api/apps/v1"
	"os"
	"testing"
)

// Compare actual rendered Kubernetes templates with the same guard as the webhook.
func TestRenderedDeployment(t *testing.T) {
	dir := os.Getenv("TRG31_TEST_DIR")
	if dir == "" {
		t.Skip("use the rendered matrix for this integration test")
	}
	for _, mode := range []string{"B", "C"} {
		data, err := os.ReadFile(dir + "/" + mode + "/40-challenge.json")
		if err != nil {
			t.Fatal(err)
		}
		var batch struct{ Items []json.RawMessage }
		if json.Unmarshal(data, &batch) != nil || len(batch.Items) != 2 {
			t.Fatal("batch")
		}
		var d apps.Deployment
		var a api.ArtifactTrustAssessment
		if json.Unmarshal(batch.Items[0], &d) != nil || json.Unmarshal(batch.Items[1], &a) != nil || a.Spec.Workload.Name != d.Name || a.Spec.Workload.Namespace != d.Namespace || a.Spec.Workload.Kind != "Deployment" || a.Spec.ArtifactRef == "" || *d.Spec.Replicas != 0 {
			t.Fatal(mode)
		}
		g := guard{mode: mode, image: a.Spec.ArtifactRef}
		if mode == "C" {
			g.gate = d.Spec.Template.Spec.InitContainers[0].Image
		}
		if !g.checkPod(d.Spec.Template.Spec) {
			t.Fatal(mode)
		}
		d.Spec.Template.Spec.Containers[0].Image = "foreign"
		if g.checkPod(d.Spec.Template.Spec) {
			t.Fatal(mode, "wrong image")
		}
	}
}
