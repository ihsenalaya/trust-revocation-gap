// SPDX-License-Identifier: Apache-2.0
package dry

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	adm "k8s.io/api/admissionregistration/v1"
	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

type local struct {
	inner http.RoundTripper
	host  string
}

func (g local) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != g.host {
		return nil, fmt.Errorf("nonlocal")
	}
	q := r.URL.Query()
	if r.Method != "GET" && (r.Method != "POST" || (r.URL.Path != "/api/v1/namespaces" && (q.Get("dryRun") != "All" || q.Get("fieldValidation") != "Strict"))) {
		return nil, fmt.Errorf("unsafe transport")
	}
	return g.inner.RoundTrip(r)
}
func TestManifests(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("KUBECONFIG") != "/dev/null" || os.Getenv("TRG_BG_TEST") != "dry" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		t.Fatal("isolation")
	}
	data, err := os.ReadFile("fixture.json")
	must(err)
	var requests map[string][]u.Unstructured
	must(json.Unmarshal(data, &requests))
	existing := false
	env := &envtest.Environment{UseExistingCluster: &existing, BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"), CRDDirectoryPaths: []string{"../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		_ = env.Stop()
		t.Fatal(err)
	}
	defer func() { must(env.Stop()) }()
	target, err := url.Parse(cfg.Host)
	must(err)
	if target.Scheme != "https" || !net.ParseIP(target.Hostname()).IsLoopback() || !net.ParseIP(env.ControlPlane.Etcd.URL.Hostname()).IsLoopback() {
		t.Fatal("nonlocal environment")
	}
	cfg.QPS = 70
	cfg.Burst = 100
	cfg.Timeout = 10 * time.Second
	cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper { return local{rt, target.Host} })
	c, err := client.New(cfg, client.Options{})
	must(err)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	empty := func() {
		var nodes core.NodeList
		var pods core.PodList
		var deps app.DeploymentList
		var agents app.DaemonSetList
		var hooks adm.ValidatingWebhookConfigurationList
		must(c.List(ctx, &nodes))
		must(c.List(ctx, &pods))
		must(c.List(ctx, &deps))
		must(c.List(ctx, &agents))
		must(c.List(ctx, &hooks))
		if len(nodes.Items)+len(pods.Items)+len(deps.Items)+len(agents.Items)+len(hooks.Items) != 0 {
			t.Fatal("unexpected installation")
		}
	}
	empty()
	opt := &client.CreateOptions{DryRun: []string{m.DryRunAll}, Raw: &m.CreateOptions{FieldValidation: m.FieldValidationStrict}}
	check := func(arm string, i int, z u.Unstructured) {
		k := z.GroupVersionKind().Kind
		switch k {
		case "Namespace", "ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Service", "Deployment", "ValidatingWebhookConfiguration", "DaemonSet", "ConfigMap", "IngressClass", "Ingress", "ArtifactTrustAssessment", "NetworkPolicy":
		default:
			t.Fatalf("forbidden kind %s", k)
		}
		e := c.Create(ctx, z.DeepCopy(), opt)
		if e != nil {
			t.Errorf("%s %s %s: %v", arm, k, z.GetName(), e)
			return
		}
		fmt.Printf("VALID %s %d %s %s\n", arm, i, k, z.GetName())
	}
	for _, arm := range []string{"R", "E"} {
		if len(requests[arm]) == 0 {
			t.Fatal("empty fixture")
		}
		for i, z := range requests[arm] {
			if z.GetKind() == "Namespace" {
				check(arm, i, z)
			}
		}
	}
	for _, ns := range []string{"trg31-bg", "trg31-bg-system"} {
		must(c.Create(ctx, &core.Namespace{ObjectMeta: m.ObjectMeta{Name: ns}}))
	}
	bad := &u.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "sentinel", "namespace": "trg31-bg"}, "unknownSentinel": "forbidden"}}
	if err := c.Create(ctx, bad, opt); err == nil || !apierrors.IsBadRequest(err) || !strings.Contains(err.Error(), "unknownSentinel") {
		t.Fatal("no strict rejection")
	}
	for _, arm := range []string{"R", "E"} {
		for i, z := range requests[arm] {
			if z.GetKind() != "Namespace" {
				check(arm, i, z)
			}
		}
	}
	empty()
	if !t.Failed() {
		fmt.Printf("CONFIRMED R=%d E=%d dryRun=All fieldValidation=Strict rejected=1 nodes=0 pods=0 deployments=0 daemonsets=0 validatinghooks=0\n", len(requests["R"]), len(requests["E"]))
	}
}
