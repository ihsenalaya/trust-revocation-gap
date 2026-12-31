// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Initial after-PATCH observation only. Read-only convergence samples never
// replace afterScale31, pending32, journal confirmation or the final action.
// No read retry on identity mismatch, API failure, or replacement.
const maxSamples32 = 3

func sameScale32(d, ref *apps.Deployment) bool {
	return ref.UID != "" && d.UID == ref.UID && d.Name == ref.Name && d.Namespace == ref.Namespace &&
		d.ResourceVersion != "" && d.DeletionTimestamp == nil && d.Generation == ref.Generation &&
		d.Generation > 0 && d.Status.ObservedGeneration >= 0 && d.Status.ObservedGeneration <= d.Generation &&
		d.Spec.Replicas != nil && *d.Spec.Replicas == 0 &&
		d.Annotations["trustgap.io/evict-scaled-to-zero"] == "true" &&
		reflect.DeepEqual(d.Spec.Selector, ref.Spec.Selector) && reflect.DeepEqual(d.Spec.Template, ref.Spec.Template)
}

// All decision, Pod and RS checks remain mandatory in the normal path.
func initialScope32(d *apps.Deployment, sets []apps.ReplicaSet, pods []core.Pod, ids []string) (fenceReceipt31, error) {
	r := fence31(d, sets, pods)
	err := errors.New("changed initial scale scope")
	if len(ids) != 5 || string(d.UID) != ids[0] || len(r.Sets) != 1 || len(pods) > 2 {
		return r, err
	}
	rs := r.Sets[0]
	if string(rs.UID) != ids[2] || rs.RV == "" || rs.Generation < 1 || rs.Observed < 0 || rs.Observed > rs.Generation || rs.Desired == nil || *rs.Desired < 0 || *rs.Desired > 2 {
		return r, err
	}
	for i := range sets {
		x := &sets[i]
		if x.UID != rs.UID {
			if x.Spec.Template.Labels[target31] == d.Name {
				return r, err
			}
			continue
		}
		ref := m.GetControllerOf(x)
		if ref == nil || ref.Name != d.Name || ref.Kind != "Deployment" || ref.APIVersion != "apps/v1" || len(x.OwnerReferences) != 1 || x.Name == "" || x.DeletionTimestamp != nil || x.Namespace != d.Namespace {
			return r, err
		}
	}
	seen := map[string]bool{}
	for i := range pods {
		p := &pods[i]
		owner := m.GetControllerOf(p)
		key := string(p.UID)
		if (key != ids[3] && key != ids[4]) || seen[key] || p.Namespace != d.Namespace || p.ResourceVersion == "" || owner == nil || string(owner.UID) != ids[2] || len(p.OwnerReferences) != 1 {
			return r, err
		}
		seen[key] = true
	}
	return r, nil
}

func (c *control31) converge32(ctx context.Context, f *frame31, d *apps.Deployment) error {
	if !rememberEnabled() || c.cilium || c.backend != "B" || c.originFor(f) == "" {
		return nil
	}
	if !sameScale32(d, &f.dep) {
		return errors.New("initial scale not bound")
	}
	// Three scoped observations maximum, two waits of one existing sample period.
	bounded, cancel := context.WithTimeout(ctx, 4*samplePeriod)
	defer cancel()
	for sample := 0; sample < maxSamples32; sample++ {
		if sample > 0 {
			select {
			case <-bounded.Done():
				return bounded.Err()
			case <-time.After(samplePeriod):
			}
		}
		pre := sample32()
		if sample > 0 {
			var next apps.Deployment
			if err := c.Get(bounded, c.key(c.work), &next); err != nil {
				return err
			}
			if !sameScale32(&next, &f.dep) {
				return errors.New("deployment changed during initial scale")
			}
			*d = next
		}
		pods, err := c.targets(bounded, f)
		if err != nil {
			return err
		}
		var sets apps.ReplicaSetList
		if e := c.List(bounded, &sets, client.InNamespace(c.ns)); e != nil {
			return e
		}
		if sets.Continue != "" || sets.ResourceVersion == "" {
			return errors.New("partial initial set list")
		}
		r, err := initialScope32(d, sets.Items, pods, c.origin.IDs)
		rows := map[string]string{}
		for i := range pods {
			rows[string(pods[i].UID)] = pods[i].ResourceVersion
		}
		entry := map[string]any{"event": "trg32_convergence", "sample": sample, "pre": pre, "post": sample32(),
			"generation": f.desired.Generation, "journal_rv": f.journal.ResourceVersion, "deployment_rv": d.ResourceVersion,
			"pods": rows, "fence": r, "scope_ok": err == nil}
		if e := json.NewEncoder(os.Stdout).Encode(entry); e != nil {
			failedTrace31.Inc()
			return e
		}
		if err != nil {
			return err
		}
		if r.Ready || sample+1 == maxSamples32 {
			return c.confirm32(bounded, f)
		}
	}
	return errors.New("initial scale not yet converged")
}
