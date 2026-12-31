//go:build linux

package main

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestJoin36(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var start, end atomic.Int32
		all := make(chan struct{})
		var jobs [4]func(context.Context) error
		for i := range jobs {
			jobs[i] = func(c context.Context) error {
				defer end.Add(1)
				if start.Add(1) == 4 {
					close(all)
				}
				select {
				case <-all:
				case <-c.Done():
					return reject
				}
				if fail && i == 1 {
					return reject
				}
				return nil
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := together36(ctx, jobs)
		cancel()
		if (err != nil) != fail || end.Load() != 4 {
			t.Fatal("failed join", err, end.Load())
		}
	}
}

func TestFreshOwners36(t *testing.T) {
	for _, m := range []string{"ok", "rs", "pod", "dep", "owner", "count", "image", "node", "duplicate", "deleted"} {
		t.Run(m, func(t *testing.T) {
			c, b, _, _ := fixture()
			h := route36{b.Pod, "rs", uuid(29), b.Workload}
			meta := func(name, u string) metadata {
				return metadata{Name: name, UID: u, Namespace: c.Namespace, ResourceVersion: "opaque", Labels: map[string]string{selector: c.Workload}}
			}
			p := pod{Metadata: meta("pod", b.Pod)}
			p.Metadata.OwnerReferences = []owner{{"apps/v1", "ReplicaSet", h.rsName, h.rsUID, true}}
			p.Spec.NodeName = c.Node
			p.Spec.Containers = []containerSpec{{Name: "app", Image: c.Image}}
			p.Spec.InitContainers = []containerSpec{{Name: gateName, Image: c.Gate}}
			g := phase{Name: gateName, ImageID: c.Gate, ContainerID: "containerd://" + strings.Repeat("5", 64)}
			v := 0
			g.State.Terminated = &struct{ ExitCode *int }{&v}
			app := phase{Name: "app", ImageID: c.Image, ContainerID: b.Runtime}
			app.State.Running = &struct{ StartedAt string }{"now"}
			p.Status.ContainerStatuses = []phase{app}
			p.Status.InitContainerStatuses = []phase{g}
			x := reads36{pods: []pod{p}}
			x.rs.Metadata = meta(h.rsName, h.rsUID)
			x.rs.Metadata.OwnerReferences = []owner{{"apps/v1", "Deployment", c.Workload, b.Workload, true}}
			x.dep.Metadata = meta(c.Workload, h.dep)
			x.dep.Spec.Selector.MatchLabels = x.dep.Metadata.Labels
			x.dep.Spec.Template.Metadata = x.dep.Metadata
			x.rs.Spec.Template.Metadata = x.rs.Metadata
			switch m {
			case "rs":
				x.rs.Metadata.UID = uuid(60)
			case "dep":
				x.dep.Metadata.UID = uuid(65)
			case "owner":
				x.rs.Metadata.OwnerReferences[0].UID = uuid(62)
			case "pod":
				x.pods[0].Metadata.UID = uuid(61)
			case "count":
				x.pods = nil
			case "image":
				x.pods[0].Status.ContainerStatuses[0].ImageID = c.Gate
			case "node":
				x.pods[0].Spec.NodeName = "wrong"
			case "duplicate":
				x.pods = append(x.pods, p)
			case "deleted":
				s := "changed"
				x.dep.Metadata.DeletionTimestamp = &s
			}
			if x.validate(c, h) != (m == "ok") {
				t.Fatal(m)
			}
		})
	}
}

func TestConsume36(t *testing.T) {
	ctx := context.Background()
	var s service
	var x reads36
	x.trace.Gets = []getTrace32{{"journal", 30, 90, true}}
	dest := new(readTrace32)
	ctx = context.WithValue(context.WithValue(ctx, verified36{}, &x), traceKey32{}, dest)
	_, begin, err := s.first36(ctx)
	if err != nil || begin != 30 || !x.used || len(dest.Gets) != 1 {
		t.Fatal("not consumed")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	x.used = false
	dest.Gets = nil
	if _, _, err = s.first36(c); err == nil {
		t.Fatal("cancelled")
	}
}
