// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"time"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// An accepted eviction still needs a GET showing named absence. No repeated
// POST here. On success the unmodified c.evict re-lists Pods and ReplicaSets,
// c.step publishes the operational state, and the offline reader checks both.
func (c *control31) pgAccepted(ctx context.Context, req string, original *core.Pod) error {
	for i, wait := range []time.Duration{0, 25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond} {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
		var current core.Pod
		k := client.ObjectKeyFromObject(original)
		err := c.Get(ctx, k, &current)
		missing := pcAbsent(err, original.Name)
		emitMany("eviction", map[string]any{"phase": "get", "request_id": req, "slot": c.index, "attempt": 1,
			"pass": i + 1, "pod": original.Name, "uid": original.UID, "result": errorKind(err), "absent": missing,
			"current_uid": current.UID, "current_rv": current.ResourceVersion, "deleting": current.DeletionTimestamp != nil})
		if missing {
			return nil
		}
		if err != nil {
			return err
		}
		if current.UID != original.UID || current.Name != original.Name || current.Namespace != original.Namespace ||
			current.ResourceVersion == "" || pcOwner(&current) == nil || pcOwner(original) == nil ||
			pcOwner(&current).UID != pcOwner(original).UID || pcOwner(&current).Name != pcOwner(original).Name {
			return pcIncomplete
		}
	}
	return pcIncomplete
}
