// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"testing"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestTRG32Fast04Scope(t *testing.T) {
	f, live, _ := initialFixture()
	origin := baseline32(f, live)
	_, d, pods, _ := fastFixture()
	d.Name = "p14-work"
	d.Namespace = "protected"
	d.ResourceVersion = "D"
	d.Generation = 3
	d.Status.ObservedGeneration = 2
	yes := true
	r := apps.ReplicaSet{}
	r.Name = "initial"
	r.Namespace = d.Namespace
	r.UID = types.UID(origin.IDs[2])
	r.OwnerReferences = []m.OwnerReference{{Name: d.Name, Kind: "Deployment", APIVersion: "apps/v1", UID: d.UID, Controller: &yes}}
	r.Spec.Replicas = new(int32)
	r.ResourceVersion = "r"
	r.Generation = 3
	r.Status.ObservedGeneration = 2
	for _, xs := range [][]core.Pod{pods, live} {
		for i := range xs {
			xs[i].Namespace = d.Namespace
			xs[i].OwnerReferences[0].Name = r.Name
		}
	}
	sets := []apps.ReplicaSet{r}
	if !sameScale32(d, d) {
		t.Fatal("bound")
	}
	lag, e := initialScope32(d, sets, live, origin.IDs)
	if e != nil || lag.Ready || lag.Live != 2 || *lag.Sets[0].Desired != 0 {
		t.Fatal("fast03 not reproduced")
	}
	d.Status.ObservedGeneration = 3
	lag, e = initialScope32(d, sets, pods, origin.IDs)
	if e != nil || lag.Ready {
		t.Fatal("RS lag")
	}
	sets[0].Status.ObservedGeneration = 3
	ready, e := initialScope32(d, sets, pods, origin.IDs)
	if e != nil || !ready.Ready || ready.Live != 0 {
		t.Fatal("settled")
	}
	for _, bad := range []string{"deployment", "generation", "scale", "rs", "new-pod", "duplicate", "terminating", "foreign"} {
		dep, rs, x := d.DeepCopy(), sets[0].DeepCopy(), []core.Pod{*pods[0].DeepCopy(), *pods[1].DeepCopy()}
		switch bad {
		case "deployment":
			dep.UID = "other"
		case "generation":
			dep.Generation++
		case "scale":
			*dep.Spec.Replicas = 2
		case "rs":
			rs.UID = "other"
		case "new-pod":
			x[0].UID = "other"
		case "duplicate":
			x[0].UID = x[1].UID
		case "terminating":
			rs.DeletionTimestamp = &m.Time{}
		case "foreign":
			rs.OwnerReferences[0].Name = "foreign"
		}
		if _, e := initialScope32(dep, []apps.ReplicaSet{*rs}, x, origin.IDs); sameScale32(dep, d) && e == nil {
			t.Fatal(bad)
		}
	}
}

type refuseList32 struct {
	client.Client
	err   error
	calls int
}

func (s *refuseList32) List(_ context.Context, _ client.ObjectList, _ ...client.ListOption) error {
	s.calls++
	return s.err
}
func TestTRG32Fast04NoSwallowedAPIError(t *testing.T) {
	t.Setenv(rememberKey, "1")
	t.Setenv(fastKey, "")
	allow, pods, _ := initialFixture()
	frame, d, _, _ := fastFixture()
	d.ResourceVersion = "d"
	frame.dep = *d.DeepCopy()
	frame.before = allow.desired
	frame.desired.Version = 8
	frame.journal.ResourceVersion = "9"
	stub := &refuseList32{err: errors.New("API unavailable")}
	c := &control31{backend: "B", Client: stub, origin: baseline32(allow, pods)}
	if err := c.converge32(context.Background(), frame, d); err != stub.err || stub.calls != 1 {
		t.Fatal("API error")
	}
	frame.desired.Version--
	if err := c.converge32(context.Background(), frame, d); err != nil || stub.calls != 1 {
		t.Fatal("foreign origin")
	}
}
