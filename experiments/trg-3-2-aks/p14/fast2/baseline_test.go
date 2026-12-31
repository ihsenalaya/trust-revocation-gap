// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strings"
	"testing"
	"time"
)

func initialFixture() (*frame31, []core.Pod, string) {
	f, _, pods, origin := fastFixture()
	f.desired.State = "TRUSTED"
	f.desired.Digest = "trusted-commit"
	f.desired.Version = 7
	f.desired.Generation = 7
	f.dep.Spec.Replicas = new(int32)
	*f.dep.Spec.Replicas = 2
	f.public.Data = f.desired.data("applied")
	f.public.ResourceVersion = "8"
	for i := range pods {
		p := &pods[i]
		p.DeletionTimestamp = nil
		p.DeletionGracePeriodSeconds = nil
		p.Status.Phase = core.PodRunning
		p.Status.ContainerStatuses = []core.ContainerStatus{{Ready: true, State: core.ContainerState{
			Running: &core.ContainerStateRunning{}}}}
	}
	return f, pods, origin
}
func TestTRG32FastInitial(t *testing.T) {
	t.Setenv(rememberKey, "1")
	t.Setenv(fastKey, "")
	f, pods, origin := initialFixture()
	revoke, dep, left, _ := fastFixture()
	c := &control31{backend: "B"}
	pods[0], pods[1] = pods[1], pods[0]
	f.candidate = baseline32(f, pods)
	if f.candidate == nil || strings.Join(f.candidate.IDs, ",") != origin {
		t.Fatal("baseline")
	}
	for _, bad := range []string{"status", "operational", "action", "wrong-channel"} {
		var action, status error
		op := "applied"
		switch bad {
		case "status":
			status = errors.New("status")
		case "action":
			action = errors.New("action")
		case "operational":
			op = "failed"
		case "wrong-channel":
			f.public.Data = f.desired.data("pending")
		}
		c.certify(f, op, action, status)
		if c.origin != nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	f.public.Data = f.desired.data("applied")
	c.certify(f, "applied", nil, nil)
	revoke.before = f.desired
	revoke.journal.ResourceVersion = "9"
	revoke.desired.Version = 8
	if c.originFor(revoke) != origin || pending32(revoke, dep, left, left, c.originFor(revoke)) == nil {
		t.Fatal("initial")
	}
	for i := 0; i < 5; i++ {
		x := *revoke
		switch i {
		case 0:
			x.before.Digest = "other"
		case 1:
			x.before.Generation--
		case 2:
			x.journal.ResourceVersion = "8"
		case 3:
			x.desired.Version--
		case 4:
			x.desired.Generation++
		}
		if c.originFor(&x) != "" {
			t.Fatal("nonconsecutive")
		}
	}
	t.Setenv(fastKey, origin)
	if c.originFor(revoke) != "" {
		t.Fatal("two origins")
	}
	t.Setenv(rememberKey, "")
	if c.originFor(revoke) != origin {
		t.Fatal("restart")
	}
}
func TestTRG32FastNeverAdopt(t *testing.T) {
	for n := 0; n < 9; n++ {
		f, pods, _ := initialFixture()
		switch n {
		case 0:
			pods[1].Status.ContainerStatuses[0].Ready = false
		case 1:
			pods[0].UID = pods[1].UID
		case 2:
			pods[0].Status.Phase = core.PodFailed
		case 3:
			pods[0].OwnerReferences[0].UID = "other"
		case 4:
			pods[0].Status.ContainerStatuses[0].RestartCount = 1
		case 5:
			f.desired.State = "REVOKED"
		case 6:
			*f.dep.Spec.Replicas = 1
		case 7:
			pods[0].ResourceVersion = ""
		case 8:
			pods[1].Status.ContainerStatuses[0].State.Running = nil
		}
		if baseline32(f, pods) != nil {
			t.Fatalf("case %d", n)
		}
	}
}

type pairedClient struct {
	client.Client
	started  chan struct{}
	released chan struct{}
	a, d     error
}

func (p *pairedClient) Get(ctx context.Context, k client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	switch k.Name {
	case "ata":
		close(p.started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.released:
			return p.a
		}
	case "work":
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.started:
			close(p.released)
			return p.d
		}
	}
	panic("wrong name")
}
func TestTRG32FastPairedGet(t *testing.T) {
	t.Setenv(fastKey, "bound")
	t.Setenv(rememberKey, "")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, which := range []string{"", "ata", "work"} {
		p := &pairedClient{started: make(chan struct{}), released: make(chan struct{})}
		bad := errors.New("bad identity")
		if which == "ata" {
			p.a = bad
		}
		if which == "work" {
			p.d = bad
		}
		c := &control31{Client: p, backend: "B", name: "ata", work: "work"}
		err := c.readPair(ctx, &frame31{})
		if ctx.Err() != nil || (which == "" && err != nil) || (which != "" && err != bad) {
			t.Fatal("read fence")
		}
	}
}
