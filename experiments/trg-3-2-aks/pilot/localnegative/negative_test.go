// SPDX-License-Identifier: Apache-2.0
package main

import (
	"golang.org/x/sys/unix"
	"testing"
)

func TestLocalNegative(t *testing.T) {
	id := "10000000-0000-0000-0000-000000000001"
	for _, n := range []string{"nv32h-01-1-h5q", "nv32h-01-2-h5q"} {
		if !qualification(n, "contrast-h05-event", "trg31-hc-a", "target", id) ||
			qualification(n, "contrast-h05-event", "trg31-hc-u", "target", id) ||
			qualification(n, "contrast-h05-event", "trg31-hc-a", "witness", id) ||
			qualification(n, "contrast-h05-event", "trg31-hc-a", "target", "") ||
			qualification(n, "wrong", "trg31-hc-a", "target", id) {
			t.Fatal("scope")
		}
	}
	for _, n := range []string{"nv32h-01-1", "nv32h-01-1-h5", "nv32h-02-1-h5q"} {
		if qualification(n, "contrast-h05-event", "trg31-hc-a", "target", id) {
			t.Fatal("collision")
		}
	}
	if !qualification("nv32h-01-1-h5q", "contrast-h05-event-c", "trg31-hc-a", "target", id) ||
		qualification("nv32h-01-2-h5q", "contrast-h05-event-c", "trg31-hc-a", "target", id) {
		t.Fatal("combined")
	}
	if localStatus(nil) != "connected" || localStatus(unix.EPERM) != "denied" ||
		localStatus(unix.ECONNREFUSED) != "refused" || localStatus(unix.EINTR) != "error" ||
		localStatus(unix.ETIMEDOUT) != "timeout" {
		t.Fatal("status")
	}
	local = &localCollector{make(chan localJob, 80), make(chan struct{})}
	defer func() { local = nil }()
	for i := 0; i < 320; i++ {
		p := healthProbe{deadline: 1}
		p.notifyLocal(data{"seq": i, "flow": "target_health", "source_port": 30000})
		p.retire(data{})
	}
	if len(local.work) != 80 {
		t.Fatal("count")
	}
	for i := 0; i < 80; i++ {
		job := <-local.work
		if job.seq != 4*i || job.port != 30000 || <-job.retired < job.registered {
			t.Fatal("alignment")
		}
	}
}
