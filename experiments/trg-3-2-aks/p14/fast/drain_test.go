// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func fastFixture() (*frame31, *apps.Deployment, []core.Pod, string) {
	ids := []string{}
	for i := 1; i <= 5; i++ {
		ids = append(ids, fmt.Sprintf("aaaa0000-0000-0000-0000-%012d", i))
	}
	f := &frame31{}
	f.dep.UID = types.UID(ids[0])
	f.ata.UID = types.UID(ids[1])
	f.journal.ResourceVersion = "8"
	f.desired.State = "REVOKED"
	f.desired.Action = "evict"
	f.desired.Generation = 8
	d := f.dep.DeepCopy()
	d.Spec.Replicas = new(int32)
	d.Generation = 3
	d.Status.ObservedGeneration = 3
	d.Annotations = map[string]string{"trustgap.io/evict-scaled-to-zero": "true"}
	pods := make([]core.Pod, 2)
	for i := range pods {
		p := &pods[i]
		p.UID = types.UID(ids[3+i])
		p.ResourceVersion = "2"
		yes := true
		p.OwnerReferences = []m.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Controller: &yes, UID: types.UID(ids[2])}}
		until := m.NewTime(time.Now().Add(time.Second))
		grace := int64(30)
		p.DeletionTimestamp = &until
		p.DeletionGracePeriodSeconds = &grace
		p.Spec.TerminationGracePeriodSeconds = &grace
	}
	return f, d, pods, strings.Join(ids, ",")
}
func TestTRG32FastPending(t *testing.T) {
	f, d, pods, x := fastFixture()
	p := pending32(f, d, pods, pods[:1], x)
	if p == nil || len(p.Pods) != 1 || failedOrPending(errors.Join(nil, p, nil)) != "pending" || failedOrPending(nil) != "applied" {
		t.Fatal("wrong drain state")
	}
	if failedOrPending(errors.Join(errors.New("policy error"), p)) != "failed" ||
		failedOrPending(errors.New("eviction error")) != "failed" {
		t.Fatal("hidden failure")
	}
	for i := 0; i < 16; i++ {
		f, d, pods, x = fastFixture()
		a := pods
		switch i {
		case 0:
			x = ""
		case 1:
			d.Status.ObservedGeneration--
		case 2:
			*d.Spec.Replicas = 1
		case 3:
			pods[0].DeletionTimestamp = nil
		case 4:
			pods[1].UID = "replacement"
		case 5:
			pods[0].OwnerReferences[0].UID = "foreign"
		case 6:
			pods[1].Finalizers = []string{"hold"}
		case 7:
			f.desired.State = "TRUSTED"
		case 8:
			d.UID = "other"
		case 9:
			f.ata.UID = "other"
		case 10:
			pods[1].UID = pods[0].UID
		case 11:
			pods[1].DeletionGracePeriodSeconds = nil
		case 12:
			*pods[1].DeletionGracePeriodSeconds = 0
		case 13:
			pods = nil
		case 14:
			a = a[:1]
		case 15:
			d.Annotations = nil
		}
		if pending32(f, d, a, pods, x) != nil {
			t.Fatalf("wrong pending %d", i)
		}
	}
}

type fastClient struct {
	client.Client
	calls int
}

func (c *fastClient) List(_ context.Context, out client.ObjectList, opts ...client.ListOption) error {
	q := &client.ListOptions{}
	q.ApplyOptions(opts)
	if q.Namespace != "trg31-hc-u" || q.LabelSelector.String() != target31+"=p14-work" {
		panic("scope")
	}
	c.calls++
	out.SetResourceVersion("4")
	return nil
}
func TestTRG32FastWake(t *testing.T) {
	fake := &fastClient{}
	c := &control31{Client: fake, ns: "trg31-hc-u", work: "p14-work"}
	ctx := context.Background()
	c.drain = &draining32{Until: time.Now().Add(10 * time.Second).UnixNano()}
	if !c.fastWait(ctx, time.Millisecond) || fake.calls != 0 || c.drain != nil {
		t.Fatal("early list")
	}
	c.drain = &draining32{Until: time.Now().UnixNano()}
	start := time.Now()
	if !c.fastWait(ctx, 2*time.Second) || fake.calls != 1 || time.Since(start) > 1500*time.Millisecond || c.drain != nil {
		t.Fatal("wake failed")
	}
	sub, cancel := context.WithCancel(ctx)
	cancel()
	if c.fastWait(sub, time.Second) {
		t.Fatal("ignored cancel")
	}
}
