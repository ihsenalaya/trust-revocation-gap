// SPDX-License-Identifier: Apache-2.0
package controller

import (
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"testing"
)

func TestP14Fence(t *testing.T) {
	var zero, two int32 = 0, 2
	yes := true
	d := apps.Deployment{ObjectMeta: m.ObjectMeta{Name: "work", Namespace: "test", UID: "deployment", Generation: 3}}
	d.Spec.Replicas = &zero
	d.Status.ObservedGeneration = 3
	rs := apps.ReplicaSet{ObjectMeta: m.ObjectMeta{UID: "owned", Name: "replicas", Namespace: "test", ResourceVersion: "opaque", Generation: 5, OwnerReferences: []m.OwnerReference{{Controller: &yes, Name: d.Name, UID: d.UID, Kind: "Deployment", APIVersion: "apps/v1"}}}}
	rs.Spec.Replicas = &two
	rs.Status.ObservedGeneration = 5
	p := core.Pod{ObjectMeta: m.ObjectMeta{Name: "work-first", Namespace: "test", UID: "first", OwnerReferences: []m.OwnerReference{{Controller: &yes, Name: rs.Name, UID: rs.UID, Kind: "ReplicaSet", APIVersion: "apps/v1"}}}}
	// The historical condition was already true although replacing this Pod
	// could still be requested by the ReplicaSet. Never shorten its grace.
	ready := func() bool { return fence31(&d, []apps.ReplicaSet{rs}, []core.Pod{p}).Ready }
	if ready() {
		t.Fatal("old desired replicas")
	}
	rs.Spec.Replicas = &zero
	rs.Generation++
	if ready() {
		t.Fatal("unobserved RS generation")
	}
	rs.Status.ObservedGeneration++
	if !ready() {
		t.Fatal("orphaned running Pod would not be evicted")
	}
	d.Status.ObservedGeneration--
	if ready() {
		t.Fatal("deployment lag")
	}
	d.Status.ObservedGeneration++
	if fence31(&d, nil, []core.Pod{p}).Ready {
		t.Fatal("absent owner")
	}
	old := rs.DeepCopy()
	old.UID = "other"
	old.Spec.Replicas = &two
	if fence31(&d, []apps.ReplicaSet{rs, *old}, []core.Pod{p}).Ready {
		t.Fatal("second set not scaled")
	}
	tm := m.Now()
	p.DeletionTimestamp = &tm
	v := fence31(&d, []apps.ReplicaSet{rs}, []core.Pod{p})
	if !v.Ready || v.Live != 0 || len(v.Sets) != 1 {
		t.Fatal("already being deleted")
	}
	rs.OwnerReferences[0].UID = "different"
	if ready() {
		t.Fatal("foreign replica set")
	}
}
