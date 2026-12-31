//go:build linux

package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWithdraw34(t *testing.T) {
	for _, fault := range []string{"ok", "ata", "new-owner", "stale-rv", "mutated", "trusted", "transport", "timeout", "label"} {
		t.Run(fault, func(t *testing.T) {
			c, b, r, _ := fixture()
			r.Data["state"] = "REVOKED"
			if fault == "trusted" {
				r.Data["state"] = "TRUSTED"
			}
			meta := func(u, n string) metadata {
				return metadata{Name: n, Namespace: c.Namespace, ResourceVersion: "opaque", UID: u, Labels: map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}}
			}
			record, _ := json.Marshal(map[string]any{"State": r.Data["state"], "Version": 1, "Generation": 4, "Issued": r.Data["decidedAt"], "Decided": r.Data["decidedAt"], "Expires": r.Data["expiresAt"], "Binding": map[string]string{"WorkloadUID": b.Workload, "AssessmentUID": b.Assessment, "Backend": "C", "Image": c.Image}})
			tr := &readTrace32{}
			ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey32{}, tr), time.Second)
			defer cancel()
			var n atomic.Int32
			var ready atomic.Int32
			wave := make(chan struct{})
			read := func(ctx context.Context, key, path string, out any) (uint64, uint64, error) {
				if trace32(ctx) == tr || !strings.Contains(path, "/namespaces/"+c.Namespace+"/") {
					return 0, 0, reject
				}
				before := mono()
				if !strings.HasSuffix(key, "_again") {
					if ready.Add(1) == 3 {
						close(wave)
					}
					select {
					case <-wave:
					case <-ctx.Done():
						return 0, 0, reject
					}
				} else if n.Load() < 3 {
					return 0, 0, reject
				}
				switch key {
				case "ata":
					x := out.(*assessment)
					x.Metadata = meta(b.Assessment, c.Assessment)
					x.Metadata.Generation = 1
					x.Status.ObservedGeneration = 1
					x.Spec.ArtifactRef = c.Image
					x.Spec.Workload.Kind = "Deployment"
					x.Spec.Workload.Namespace = c.Namespace
					x.Spec.Workload.Name = c.Workload
					if fault == "ata" {
						x.Status.ObservedGeneration = 0
					}
				case "decision", "decision_again":
					x := out.(*cm)
					*x = cm{meta(r.UID, "trg31-decision"+idleSuffix32), r.Data}
					if key == "decision_again" {
						if fault == "new-owner" {
							x.Metadata.UID = uuid(90)
						}
						if fault == "stale-rv" {
							x.Metadata.ResourceVersion = "moved"
						}
						if fault == "label" {
							delete(x.Metadata.Labels, selector)
						}
					}
				case "anchor", "anchor_again":
					x := out.(*cm)
					*x = cm{meta(r.Anchor, "trg31-anchor"+idleSuffix32), map[string]string{"record": string(record)}}
					if key == "anchor_again" && fault == "mutated" {
						x.Data["record"] = "{}"
					}
					if fault == "transport" {
						return 0, 0, reject
					}
					if fault == "timeout" {
						cancel()
					}
				default:
					return 0, 0, reject
				}
				end := mono()
				trace32(ctx).Gets = []getTrace32{{key, before, end, true}}
				n.Add(1)
				return before, end, nil
			}
			a := api{cfg: c}
			_, resp, err := a.withdraw34(ctx, read)
			if (err == nil) != (fault == "ok") {
				t.Fatalf("fault=%v err=%v", fault, err)
			}
			if err == nil {
				if resp.Data["state"] != "REVOKED" || len(tr.Gets) != 5 {
					t.Fatal("evidence")
				}
				for j, k := range []string{"ata", "decision", "anchor", "decision_again", "anchor_again"} {
					if tr.Gets[j].Step != k {
						t.Fatal("trace order")
					}
				}
			}
		})
	}
}
