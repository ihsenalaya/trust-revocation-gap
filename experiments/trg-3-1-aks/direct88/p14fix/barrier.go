// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The Deployment PATCH starts scale-down. It does not synchronously set
// the ReplicaSet desired count. Never evict on the pre-PATCH Pod snapshot.
type rsReceipt31 struct {
	UID                  types.UID
	RV                   string
	Generation, Observed int64
	Desired              *int32
}
type fenceReceipt31 struct {
	Event                string
	UTC                  int64
	Deployment           types.UID
	Generation, Observed int64
	Sets                 []rsReceipt31
	Live                 int
	Ready                bool
}

func fence31(d *apps.Deployment, sets []apps.ReplicaSet, pods []core.Pod) fenceReceipt31 {
	e := fenceReceipt31{Event: "trg31_scale_fence", Deployment: d.UID, Generation: d.Generation, Observed: d.Status.ObservedGeneration}
	e.Ready = d.UID != "" && d.DeletionTimestamp == nil && d.Generation > 0 && d.Status.ObservedGeneration == d.Generation && d.Spec.Replicas != nil && *d.Spec.Replicas == 0
	ids := map[types.UID]string{}
	for i := range sets {
		rs := &sets[i]
		ref := m.GetControllerOf(rs)
		if ref == nil || ref.UID != d.UID {
			if rs.Spec.Template.Labels[target31] == d.Name {
				e.Ready = false
			}
			continue
		}
		e.Sets = append(e.Sets, rsReceipt31{rs.UID, rs.ResourceVersion, rs.Generation, rs.Status.ObservedGeneration, rs.Spec.Replicas})
		if len(rs.OwnerReferences) != 1 || ref.Name != d.Name || ref.Kind != "Deployment" || ref.APIVersion != "apps/v1" || rs.UID == "" || rs.Name == "" || rs.ResourceVersion == "" || rs.DeletionTimestamp != nil || rs.Namespace != d.Namespace || rs.Spec.Replicas == nil || *rs.Spec.Replicas != 0 || rs.Generation < 1 || rs.Status.ObservedGeneration != rs.Generation {
			e.Ready = false
		}
		ids[rs.UID] = rs.Name
	}
	for i := range pods {
		p := &pods[i]
		ref := m.GetControllerOf(p)
		if ref == nil || ids[ref.UID] == "" || ids[ref.UID] != ref.Name || p.Namespace != d.Namespace {
			e.Ready = false
		}
		if p.DeletionTimestamp == nil {
			e.Live++
		}
	}
	e.UTC = time.Now().UnixNano()
	return e
}

func (c *control31) afterScale31(ctx context.Context, f *frame31, d *apps.Deployment) ([]core.Pod, error) {
	// Existing ownership, selector, template, image, Pod and RS checks.
	pods, err := c.targets(ctx, f)
	if err != nil {
		return nil, err
	}
	var sets apps.ReplicaSetList
	if err = c.List(ctx, &sets, client.InNamespace(c.ns)); err != nil {
		return nil, err
	}
	receipt := fence31(d, sets.Items, pods)
	if err = json.NewEncoder(os.Stdout).Encode(receipt); err != nil {
		failedTrace31.Inc()
	}
	if !receipt.Ready {
		// Existing error path preserves the denial, reports a failed API action
		// and reschedules independently of changes in the trust decision.
		return nil, errors.New("scale-down not yet observed by Deployment and owned ReplicaSets")
	}
	return pods, nil
}
