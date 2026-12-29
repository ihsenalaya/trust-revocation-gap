//go:build linux

package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func withdrawnFixture(t *testing.T) (config, binding, lease, snapshot, update, moment) {
	t.Helper()
	c, b, r, n := fixture()
	t0 := time.Unix(0, int64(n.UTC)).UTC()
	l, e := transition(c, initial(c, b.Pod, b.Parent), b, r, n, true)
	if e != nil {
		t.Fatal(e)
	}
	members := snapshot{
		Proxy:   peer{uuid(10), "containerd://" + strings.Repeat("3", 64), "proxy", uuid(11), uuid(12), 2},
		Backend: peer{uuid(20), "containerd://" + strings.Repeat("4", 64), "backend", uuid(21), uuid(22), 3},
		Until:   n.Boot + uint64(peerTTL)}
	l, e = bindPeers(l, b, 1, members, n.Boot)
	if e != nil {
		t.Fatal(e)
	}
	a := anchorRecord{Generation: 5, State: "REVOKED", Version: 4, Isolation: "drain",
		Withdrawn: t0.Format(time.RFC3339Nano), DrainUntil: t0.Add(14 * time.Second).Format(time.RFC3339Nano),
		Decided: t0.Format(time.RFC3339Nano), Issued: t0.Format(time.RFC3339Nano), Expires: t0.Add(maxTTL).Format(time.RFC3339Nano)}
	a.Binding.AssessmentUID = b.Assessment
	a.Binding.WorkloadUID = b.Workload
	a.Binding.Image = c.Image
	a.Binding.Backend = c.Mode
	a.Binding.SpecHash = "fixed"
	j, _ := json.Marshal(a)
	m := cm{Metadata: metadata{Name: "trg31-anchor-blue", Namespace: c.Namespace, ResourceVersion: "5", UID: r.Anchor, Labels: map[string]string{selector: "blue", "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}}, Data: map[string]string{"record": string(j)}}
	u, e := parseUpdate(c, m, 50, 80)
	if e != nil {
		t.Fatal(e)
	}
	return c, b, l, members, u, n
}
func TestDrainBoundAndReplay(t *testing.T) {
	c, b, l, peers, u, n := withdrawnFixture(t)
	d := withdraw(l, u, n)
	if d.Grant != 2 || d.Generation != 5 || d.Deadline != n.Boot+uint64(14*time.Second) || d.Received != 80 || phaseName(d, n.Boot) != "selective" {
		t.Fatal(d)
	}
	for i := 1; i < 14; i++ {
		n.Boot += uint64(time.Second)
		n.UTC += uint64(time.Second)
		// Replayed delivery and fresh peer leases cannot slide the deadline.
		peers.Until = n.Boot + uint64(peerTTL)
		again := withdraw(d, u, n)
		if again != d {
			t.Fatal("duplicate mutates grant")
		}
		check, e := bindPeers(again, b, 1, peers, n.Boot)
		if e != nil || check.Deadline != d.Deadline || phaseName(check, n.Boot) != "selective" {
			t.Fatal("early stop")
		}
		d = check
	}
	n.Boot += uint64(time.Second)
	n.UTC += uint64(time.Second)
	if phaseName(d, n.Boot) != "isolated" || withdraw(d, u, n).Grant != 0 {
		t.Fatal("expiration")
	}
	_, _, r, _ := fixture()
	r.Data["generation"] = "6"
	r.Data["decidedAt"] = "2026-01-01T00:00:15Z"
	r.Data["expiresAt"] = "2026-01-01T00:00:26Z"
	if x, e := transition(c, d, b, r, n, true); e == nil || x.Grant != 0 {
		t.Fatal("post-withdrawal restoration")
	}
}
func TestFullIsFinal(t *testing.T) {
	_, _, l, _, u, n := withdrawnFixture(t)
	d := withdraw(l, u, n)
	u.Record.Isolation = "full"
	u.Record.Generation++
	full := withdraw(d, u, n)
	if full.Grant != 0 || phaseName(full, n.Boot) != "isolated" {
		t.Fatal("full")
	}
	u.Record.Isolation = "drain"
	u.Record.Generation++
	if withdraw(full, u, n).Grant != 0 || withdraw(d.deny(), u, n).Grant != 0 {
		t.Fatal("reopened")
	}
	u.Record.Generation = 5
	if withdraw(full, u, n).Grant != 0 {
		t.Fatal("replay")
	}
	u.Record.Isolation = "full"
	u.Record.DrainUntil = u.Record.Withdrawn
	if withdraw(l, u, n).Grant != 0 {
		t.Fatal("direct full")
	}
}
func TestWithdrawalMutations(t *testing.T) {
	for _, key := range []string{"ttl", "timestamp", "uid", "generation", "expired", "inactive", "peer-expired", "future", "wrong-subject", "stale-controller"} {
		_, _, l, _, u, n := withdrawnFixture(t)
		switch key {
		case "ttl":
			u.Record.DrainUntil = "2026-01-01T00:00:17Z"
		case "timestamp":
			u.Record.Withdrawn = "invalid"
		case "uid":
			u.Map.Metadata.UID = uuid(90)
		case "generation":
			u.Record.Generation--
		case "expired":
			l.Deadline = n.Boot
		case "inactive":
			l.Grant = 0
		case "peer-expired":
			l.PeersUntil = n.Boot
		case "future":
			n.UTC--
		case "wrong-subject":
			u.Record.Binding.WorkloadUID = uuid(80)
		case "stale-controller":
			n.UTC += uint64(15 * time.Second)
		}
		if out := withdraw(l, u, n); out.Grant != 0 || out.Withdrawn == 0 {
			t.Fatal(key)
		}
	}
}
func TestPinPeersNoAddressReuse(t *testing.T) {
	for _, key := range []string{"uid", "runtime", "lineage", "ip", "ttl", "expired", "blue-runtime", "blue-address", "duplicate", "role", "missed-heartbeat"} {
		_, b, l, p, u, n := withdrawnFixture(t)
		d := withdraw(l, u, n)
		switch key {
		case "uid":
			p.Backend.Pod = uuid(900)
		case "runtime":
			p.Backend.Runtime = "containerd://" + strings.Repeat("5", 64)
		case "lineage":
			p.Proxy.Deployment = uuid(845)
		case "ip":
			p.Backend.IP++
		case "ttl":
			p.Until++
		case "expired":
			p.Until = n.Boot
		case "blue-runtime":
			b.Runtime = p.Proxy.Runtime
		case "blue-address":
			d.Blue = 4
		case "duplicate":
			p.Proxy.IP = p.Backend.IP
		case "role":
			p.Backend.Role = "green"
		case "missed-heartbeat":
			n.Boot = p.Until
			p.Until += 100
		}
		if out, e := bindPeers(d, b, 1, p, n.Boot); e == nil || out.Grant != 0 {
			t.Fatal(key)
		}
	}
}
func TestGreenAndForeignNeverSelected(t *testing.T) {
	c, _, _, _, u, _ := withdrawnFixture(t)
	for _, key := range []string{selector, "trg31.io/manager", "trg31.io/workload", "trg31.io/assessment"} {
		old := u.Map.Metadata.Labels[key]
		u.Map.Metadata.Labels[key] = "green"
		if _, e := parseUpdate(c, u.Map, 1, 2); e == nil {
			t.Fatal(key)
		}
		u.Map.Metadata.Labels[key] = old
	}
	c.Mode = "R"
	if _, e := parseUpdate(c, u.Map, 1, 2); e == nil {
		t.Fatal("arm mismatch")
	}
	c.Workload = "green"
	if c.valid() {
		t.Fatal("green")
	}
	c.Workload = "proxy"
	if c.valid() {
		t.Fatal("proxy")
	}
}
func TestBoundedMetrics(t *testing.T) {
	_, _, l, _, u, n := withdrawnFixture(t)
	d := withdraw(l, u, n)
	var m telemetry
	m.begin(1)
	m.watch(true)
	var v [24]counters
	m.path(l, v, 100, "trusted", true)
	v[9] = counters{Simulated: 3, Pass: 2}
	m.path(d, v, 130, "withdrawal", true)
	out := httptest.NewRecorder()
	m.ServeHTTP(out, httptest.NewRequest("GET", "/metrics", nil))
	b := out.Body.String()
	for _, s := range []string{"trg31_bg_watch_up 1", "trg31_bg_channel_to_activation_seconds 0.000000050",
		"trg31_bg_packets_total{direction=\"ingress\",path=\"webhook\",phase=\"selective\",outcome=\"would_drop\"} 3"} {
		if !strings.Contains(b, s) {
			t.Fatal(s)
		}
	}
	if strings.Contains(b, text(l.Pod)) || strings.Contains(b, text(l.ProxyUID)) {
		t.Fatal("private label")
	}
}

func TestPeerLineage(t *testing.T) {
	c, b, _, _ := fixture()
	makeMetadata := func(name string, v int) metadata {
		return metadata{Name: name, Namespace: c.Namespace, ResourceVersion: "5", UID: uuid(v), Labels: map[string]string{selector: "proxy"}}
	}
	var rs, dep workload
	dep.Metadata = makeMetadata("proxy", 51)
	dep.Spec.Template.Metadata = makeMetadata("proxy", 52)
	dep.Spec.Selector.MatchLabels = map[string]string{selector: "proxy"}
	rs.Metadata = makeMetadata("replicas", 53)
	rs.Metadata.OwnerReferences = []owner{{"apps/v1", "Deployment", "proxy", dep.Metadata.UID, true}}
	rs.Spec.Template.Metadata = makeMetadata("replicas", 54)
	var p pod
	p.Metadata = makeMetadata("proxy-pod", 55)
	p.Metadata.OwnerReferences = []owner{{"apps/v1", "ReplicaSet", "replicas", rs.Metadata.UID, true}}
	p.Spec.ServiceAccountName = "proxy"
	p.Spec.NodeName = c.Node
	p.Spec.Containers = []containerSpec{{Name: "app", Image: c.Bench}}
	p.Status.Phase = "Running"
	p.Status.PodIP = "192.0.2.6"
	p.Status.PodIPs = []struct{ IP string }{{p.Status.PodIP}}
	p.Status.Conditions = []struct{ Type, Status string }{{"Ready", "True"}}
	app := phase{Name: "app", ContainerID: b.Runtime, ImageID: c.Bench}
	app.State.Running = &struct{ StartedAt string }{"now"}
	p.Status.ContainerStatuses = []phase{app}
	if v, e := identify(c, p, rs, dep); e != nil || v.Pod != p.Metadata.UID || v.IP != 0xc0000206 {
		t.Fatal("valid proxy rejected")
	}
	try := func(p pod) {
		t.Helper()
		if _, e := identify(c, p, rs, dep); e == nil {
			t.Fatal("unverified peer")
		}
	}
	x := p
	x.Spec.Containers = []containerSpec{{Name: "app", Image: c.Image}}
	try(x)
	x = p
	x.Spec.ServiceAccountName = "green"
	try(x)
	x = p
	x.Status.PodIPs = nil
	try(x)
	x = p
	x.Status.Conditions = []struct{ Type, Status string }{{"Ready", "False"}}
	try(x)
	x = p
	x.Metadata.OwnerReferences = nil
	try(x)
	x = p
	x.Metadata.Labels = map[string]string{selector: "green"}
	try(x)
	x = p
	x.Spec.HostNetwork = true
	try(x)
	x = p
	x.Status.ContainerStatuses = nil
	try(x)
}
