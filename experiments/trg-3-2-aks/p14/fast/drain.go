// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The signed denial remains authoritative. This narrower signal only changes
// how the existing failure path reports an observed, incomplete termination.
const fastKey = "TRG32_FAST_ORIGIN"
const samplePeriod = 250 * time.Millisecond

type fastPod struct {
	UID, Owner, RV string
	DeleteAt       int64
	Grace          int64
}
type draining32 struct {
	Deployment, Assessment, RS, JournalRV string
	Generation                            uint64
	DeploymentGeneration, Observed        int64
	Pods                                  []fastPod
	Until                                 int64
}

func (d *draining32) Error() string { return "initial pods are terminating" }

// Called only after afterScale31 has verified Deployment and ReplicaSets.
// Both the freshly observed list and the second, post-action list must be
// non-empty subsets of the pre-revocation identities. No new or live Pod.
func pending32(f *frame31, d *apps.Deployment, after, left []core.Pod, origin string) *draining32 {
	ids := strings.Split(origin, ",")
	if len(ids) != 5 || len(left) == 0 || len(after) == 0 || len(after) > 2 || len(left) > len(after) {
		return nil
	}
	seen := map[string]bool{}
	for _, v := range ids {
		if seen[v] || !fastUUID.MatchString(v) {
			return nil
		}
		seen[v] = true
	}
	if ids[0] != string(f.dep.UID) || ids[0] != string(d.UID) || ids[1] != string(f.ata.UID) ||
		d.DeletionTimestamp != nil || d.Spec.Replicas == nil || *d.Spec.Replicas != 0 ||
		d.Generation < 1 || d.Status.ObservedGeneration != d.Generation ||
		d.Annotations["trustgap.io/evict-scaled-to-zero"] != "true" || f.journal.ResourceVersion == "" ||
		f.desired.Generation == 0 || string(f.desired.State) != "REVOKED" || string(f.desired.Action) != "evict" {
		return nil
	}
	p := &draining32{Deployment: ids[0], Assessment: ids[1], RS: ids[2], JournalRV: f.journal.ResourceVersion,
		Generation: f.desired.Generation, DeploymentGeneration: d.Generation, Observed: d.Status.ObservedGeneration}
	remaining := map[string]fastPod{}
	for round, rows := range [][]core.Pod{after, left} {
		for i := range rows {
			v := &rows[i]
			id := string(v.UID)
			o := m.GetControllerOf(v)
			if id != ids[3] && id != ids[4] || v.ResourceVersion == "" || len(v.OwnerReferences) != 1 || o == nil ||
				o.Kind != "ReplicaSet" || o.APIVersion != "apps/v1" || string(o.UID) != ids[2] ||
				v.DeletionTimestamp == nil || v.DeletionTimestamp.IsZero() || v.DeletionGracePeriodSeconds == nil ||
				*v.DeletionGracePeriodSeconds != 30 || v.Spec.TerminationGracePeriodSeconds == nil ||
				*v.Spec.TerminationGracePeriodSeconds != 30 || len(v.Finalizers) != 0 {
				return nil
			}
			pod := fastPod{id, string(o.UID), v.ResourceVersion, v.DeletionTimestamp.UnixNano(), *v.DeletionGracePeriodSeconds}
			if round == 0 {
				if _, ok := remaining[id]; ok {
					return nil
				}
				remaining[id] = pod
			} else {
				old, ok := remaining[id]
				if !ok || old.DeleteAt != pod.DeleteAt {
					return nil
				}
				delete(remaining, id)
				p.Pods = append(p.Pods, pod)
				if pod.DeleteAt > p.Until {
					p.Until = pod.DeleteAt
				}
			}
		}
	}
	return p
}

var fastUUID = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

// errors.Is alone would hide a joined policy or transport failure.
func justDrain(err error) *draining32 {
	if p, ok := err.(*draining32); ok {
		return p
	}
	if x, ok := err.(interface{ Unwrap() []error }); ok {
		if a := x.Unwrap(); len(a) == 1 {
			return justDrain(a[0])
		}
	}
	return nil
}

func emitFast(row map[string]any) {
	row["event"] = "trg32_fast"
	row["sample"] = sample32()
	if json.NewEncoder(os.Stdout).Encode(row) != nil {
		failedTrace31.Inc()
	}
}
func (c *control31) stateFast(f *frame31, op string, action, status error) {
	if os.Getenv(fastKey) == "" {
		return
	}
	p := justDrain(action)
	if op == "pending" && p != nil && status == nil {
		c.drain = p
	}
	emitFast(map[string]any{"kind": "published", "operational": op, "generation": f.desired.Generation,
		"journal_rv": f.journal.ResourceVersion, "channel_rv": f.public.ResourceVersion,
		"status_ok": status == nil, "drain": p})
}

// At most 12 additional selector-scoped reads over the entire 3 s window
// around the reported deletion deadline. The normal timer remains a hard cap.
// An empty list merely wakes a full, fenced reconciliation; it grants nothing.
func (c *control31) fastWait(ctx context.Context, delay time.Duration) bool {
	stop := time.Now().Add(delay)
	p := c.drain
	c.drain = nil
	if p != nil {
		wake := time.Unix(0, p.Until)
		limit := wake.Add(3 * time.Second)
		if stop.Before(limit) {
			limit = stop
		}
		for probe := 0; probe < 12; probe++ {
			due := time.Now().Add(samplePeriod)
			if wake.After(due) {
				due = wake
			}
			if !due.Add(150 * time.Millisecond).Before(limit) {
				break
			}
			select {
			case <-ctx.Done():
				return false
			case <-time.After(time.Until(due)):
			}
			if !time.Now().Before(limit) {
				break
			}
			var pods core.PodList
			req, cancel := context.WithDeadline(ctx, limit)
			before := sample32()
			e := c.List(req, &pods, client.InNamespace(c.ns), client.MatchingLabels{target31: c.work})
			cancel()
			status := "observed"
			if e != nil || pods.Continue != "" || pods.ResourceVersion == "" {
				status = "unknown"
			} else if len(pods.Items) == 0 {
				status = "empty"
			}
			emitFast(map[string]any{"kind": "hint", "pre": before, "result": status, "generation": p.Generation,
				"count": len(pods.Items), "resource_version": pods.ResourceVersion})
			if status != "observed" {
				return ctx.Err() == nil
			}
		}
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Until(stop)):
		return true
	}
}

func failedOrPending(action error) string {
	if action == nil {
		return "applied"
	}
	if justDrain(action) != nil {
		return "pending"
	}
	return "failed"
}
