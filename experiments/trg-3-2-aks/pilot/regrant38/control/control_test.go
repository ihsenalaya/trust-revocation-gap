package controller

import (
	netv1 "k8s.io/api/networking/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
)

func TestRegrant38PolicyIdentity(t *testing.T) {
	p := policy38{run: "sample", assessment: "ata", workload: "work", uid: "np", rv: "opaque"}
	yes := true
	np := &netv1.NetworkPolicy{ObjectMeta: m.ObjectMeta{Name: "trustgap-quarantine-sample", Namespace: "trg31-controls", UID: "np", ResourceVersion: "opaque",
		Labels:          map[string]string{target31: "sample", "trg31.io/assessment": "ata", "trg31.io/workload": "work", "trg31.io/manager": "controller31"},
		OwnerReferences: []m.OwnerReference{{Controller: &yes, Kind: "ArtifactTrustAssessment", UID: "ata", Name: "sample", APIVersion: "trust.trustgap.io/v1alpha1"}}},
		Spec: netv1.NetworkPolicySpec{PodSelector: m.LabelSelector{MatchLabels: map[string]string{target31: "sample"}}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress, netv1.PolicyTypeEgress}}}
	opts := []client.DeleteOption{client.Preconditions{UID: &np.UID, ResourceVersion: &np.ResourceVersion}}
	if !p.bound(np, opts) || p.bound(np, nil) || p.bound(np, []client.DeleteOption{client.Preconditions{UID: &np.UID}}) {
		t.Fatal("preconditions")
	}
	for _, edit := range []func(*netv1.NetworkPolicy){
		func(x *netv1.NetworkPolicy) { x.UID = "replaced" },
		func(x *netv1.NetworkPolicy) { x.ResourceVersion = "updated" },
		func(x *netv1.NetworkPolicy) { x.OwnerReferences[0].UID = "other" },
		func(x *netv1.NetworkPolicy) { x.Labels["trg31.io/workload"] = "other" },
		func(x *netv1.NetworkPolicy) { x.Spec.PodSelector.MatchLabels[target31] = "different" },
		func(x *netv1.NetworkPolicy) { x.Spec.PolicyTypes = x.Spec.PolicyTypes[:1] },
	} {
		x := np.DeepCopy()
		edit(x)
		if p.bound(x, opts) {
			t.Fatal("unbound delete")
		}
	}
	p.deleted = true
	if p.bound(np, opts) {
		t.Fatal("duplicate delete")
	}
}
