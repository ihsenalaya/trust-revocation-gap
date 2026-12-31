// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"os"
	"reflect"
	"sort"
	"strings"

	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Only the first process has this setting. The restarted one receives its
// separate pre-revocation set, as before. Neither authorizes any action.
const rememberKey = "TRG32_FAST_BASELINE"

type originProof struct {
	IDs, Versions []string
	Generation    uint64
	JournalRV     string
	Digest        string
}

func rememberEnabled() bool {
	return os.Getenv(rememberKey) == "1" && os.Getenv(fastKey) == ""
}

// Derive the baseline from the trusted, validated, live target chain on the
// last reconciliation. Check these identities again on the REVOKED path.
func baseline32(f *frame31, pods []core.Pod) *originProof {
	if f.desired.State != "TRUSTED" || f.dep.UID == "" || f.dep.DeletionTimestamp != nil || f.dep.Spec.Replicas == nil ||
		*f.dep.Spec.Replicas != 2 || f.desired.Generation == 0 || f.journal.ResourceVersion == "" ||
		f.desired.Digest == "" || len(pods) != 2 {
		return nil
	}
	ref := m.GetControllerOf(&pods[0])
	if ref == nil {
		return nil
	}
	ids := []string{string(f.dep.UID), string(f.ata.UID), string(ref.UID)}
	versions := map[string]string{}
	for i := range pods {
		p := &pods[i]
		r := m.GetControllerOf(p)
		if r == nil || r.Kind != "ReplicaSet" || r.APIVersion != "apps/v1" || r.UID != ref.UID ||
			len(p.OwnerReferences) != 1 || p.DeletionTimestamp != nil || len(p.Finalizers) > 0 ||
			p.ResourceVersion == "" || p.Status.Phase != core.PodRunning ||
			len(p.Status.ContainerStatuses) != 1 || p.Status.ContainerStatuses[0].State.Running == nil ||
			!p.Status.ContainerStatuses[0].Ready || p.Status.ContainerStatuses[0].RestartCount != 0 ||
			p.Spec.TerminationGracePeriodSeconds == nil || *p.Spec.TerminationGracePeriodSeconds != 30 {
			return nil
		}
		ids = append(ids, string(p.UID))
		versions[string(p.UID)] = p.ResourceVersion
	}
	seen := map[string]bool{}
	for _, x := range ids {
		if seen[x] || !fastUUID.MatchString(x) {
			return nil
		}
		seen[x] = true
	}
	sort.Strings(ids[3:])
	return &originProof{ids, []string{versions[ids[3]], versions[ids[4]]}, f.desired.Generation,
		f.journal.ResourceVersion, f.desired.Digest}
}
func (c *control31) certify(f *frame31, op string, action, status error) {
	if !rememberEnabled() || f.desired.State != "TRUSTED" {
		return
	}
	c.origin = nil
	if op == "applied" && action == nil && status == nil && f.candidate != nil &&
		c.backend == "B" && !c.cilium && f.public.ResourceVersion != "" &&
		reflect.DeepEqual(f.public.Data, f.desired.data("applied")) {
		c.origin = f.candidate
		emitFast(map[string]any{"kind": "certified", "baseline": c.origin, "channel_rv": f.public.ResourceVersion})
	}
}
func (c *control31) originFor(f *frame31) string {
	if os.Getenv(rememberKey) == "" {
		return os.Getenv(fastKey)
	}
	p := c.origin
	if !rememberEnabled() || p == nil || p.Generation == 0 || f.before.Generation != p.Generation ||
		f.before.State != "TRUSTED" || f.before.Digest != p.Digest || f.before.Binding != f.desired.Binding ||
		f.desired.State != "REVOKED" || f.desired.Generation != p.Generation+1 ||
		f.desired.Version <= f.before.Version || p.JournalRV == f.journal.ResourceVersion {
		return ""
	}
	return strings.Join(p.IDs, ",")
}

// Only on the already denied restart: overlap the two identity reads, then
// validate both before reading any channel. All journal, ownership, scale,
// policy and final reloads stay fenced and all failures still propagate.
func (c *control31) readPair(ctx context.Context, f *frame31) error {
	if os.Getenv(fastKey) == "" || os.Getenv(rememberKey) != "" || c.backend != "B" || c.cilium {
		if err := c.Get(ctx, c.key(c.name), &f.ata); err != nil {
			return err
		}
		return c.Get(ctx, c.key(c.work), &f.dep)
	}
	ch := make(chan error, 1)
	go func() { ch <- c.Get(ctx, c.key(c.name), &f.ata) }()
	depErr := c.Get(ctx, c.key(c.work), &f.dep)
	if err := <-ch; err != nil {
		return err
	}
	return depErr
}
