//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func uuid(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
func fixture() (config, binding, response, moment) {
	c := config{"sample", "assessment", "web", "repo.invalid/web@sha256:" + strings.Repeat("a", 64), "repo.invalid/gate@sha256:" + strings.Repeat("e", 64), "worker", uuid(1)}
	b := binding{uuid(2), uuid(3), uuid(4), "containerd://" + strings.Repeat("d", 64), 11, 12}
	d := map[string]string{"assessmentUID": b.Assessment, "workloadUID": b.Workload, "image": c.Image,
		"backend": "C", "state": "TRUSTED", "generation": "4", "operational": "applied",
		"decidedAt": "2026-01-01T00:00:00Z", "expiresAt": "2026-01-01T00:00:12Z"}
	utc, _ := date("2026-01-01T00:00:02Z")
	return c, b, response{uuid(5), d, 10, 20, uuid(6), "record"}, moment{100, utc}
}
func TestTransitionRenewRevoke(t *testing.T) {
	c, b, r, n := fixture()
	l, e := transition(c, initial(c, b.Pod, b.Parent), b, r, n, true)
	if e != nil || l.Grant != 1 || l.Deadline != 100+uint64(10*time.Second) {
		t.Fatal(l, e)
	}
	n.Boot += 20
	dup, e := transition(c, l, b, r, n, true)
	if e != nil || dup != l {
		t.Fatal("renewal by replay")
	}
	r.Data["generation"] = "5"
	r.Data["decidedAt"] = "2026-01-01T00:00:01Z"
	r.Data["state"] = "REVOKED"
	next, e := transition(c, l, b, r, n, false)
	if e != nil || next.Generation != 5 || next.Grant != 0 {
		t.Fatal(next, e)
	}
	_, _, old, _ := fixture()
	if x, e := transition(c, next, b, old, n, true); e == nil || x.Grant != 0 || x.Generation != 5 {
		t.Fatal("rollback")
	}
}
func TestDenialMatrix(t *testing.T) {
	for k, v := range map[string]string{"assessmentUID": uuid(19), "workloadUID": uuid(20), "image": "other",
		"state": "Unknown", "operational": "pending", "backend": "B", "generation": "0", "expiresAt": "2026-01-01T00:00:13Z",
		"decidedAt": "2026-01-01T00:00:05Z"} {
		t.Run(k, func(t *testing.T) {
			c, b, r, n := fixture()
			r.Data[k] = v
			if got, _ := transition(c, initial(c, b.Pod, b.Parent), b, r, n, true); got.Grant != 0 {
				t.Fatal(k)
			}
		})
	}
}
func TestRecovery(t *testing.T) {
	c, b, r, n := fixture()
	l, _ := transition(c, initial(c, b.Pod, b.Parent), b, r, n, true)
	reset, e := transition(c, l.deny(), b, r, n, true)
	if e != nil || reset.Grant != 0 {
		t.Fatal("restart reused decision")
	}
	n.Boot = l.Deadline
	if x, _ := transition(c, l, b, r, n, true); x.Grant != 0 {
		t.Fatal("elapsed lease")
	}
	r.Data["generation"] = "5"
	r.Data["decidedAt"] = "2026-01-01T00:00:01Z"
	if x, e := transition(c, reset, b, r, n, true); e != nil || x.Grant != 1 {
		t.Fatal("fresh renewal")
	}
}
func TestReuse(t *testing.T) {
	for _, k := range []string{"parent", "child", "runtime", "pod", "boot", "decision", "anchor", "record", "same-generation-mutation"} {
		c, b, r, n := fixture()
		l, _ := transition(c, initial(c, b.Pod, b.Parent), b, r, n, true)
		switch k {
		case "parent":
			b.Parent++
		case "child":
			b.Child++
		case "runtime":
			b.Runtime = "containerd://" + strings.Repeat("a", 64)
		case "pod":
			b.Pod = uuid(66)
		case "boot":
			c.Boot = uuid(61)
		case "anchor":
			r.Anchor = uuid(26)
		case "record":
			r.Record += "x"
		case "decision":
			r.UID = uuid(99)
		case "same-generation-mutation":
			r.Data["foo"] = "other"
		}
		x, e := transition(c, l, b, r, n, true)
		if e == nil || x.Grant != 0 {
			t.Fatal(k)
		}
	}
}
func TestScope(t *testing.T) {
	c, b, _, _ := fixture()
	if !c.valid() || len(paths(b.Pod, b.Runtime)) != 6 || len(paths("../x", b.Runtime)) > 0 || len(paths(b.Pod, "docker://foo")) > 0 {
		t.Fatal("unsafe cgroup paths")
	}
	if sameImage("tag", c.Image) || !sameImage(c.Image, c.Image) {
		t.Fatal("image")
	}
	c.Namespace = "kube-system"
	if c.valid() {
		t.Fatal("system namespace")
	}
}
func TestNoRuntimeSubstitution(t *testing.T) {
	c, b, _, _ := fixture()
	var p pod
	p.Metadata = metadata{Name: "sample", Namespace: c.Namespace, UID: b.Pod, ResourceVersion: "9", Labels: map[string]string{selector: c.Workload}}
	p.Spec.NodeName = c.Node
	p.Spec.Containers = []containerSpec{{Name: "app", Image: c.Image}}
	p.Spec.InitContainers = []containerSpec{{Name: gateName, Image: c.Gate}}
	g := phase{Name: gateName, ImageID: c.Gate, ContainerID: "containerd://" + strings.Repeat("5", 64)}
	g.State.Running = &struct{ StartedAt string }{"now"}
	p.Status.InitContainerStatuses = []phase{g}
	if gate, _, e := running(p, c); e != nil || !gate {
		t.Fatal(e)
	}
	g.State.Running = nil
	n := 0
	g.State.Terminated = &struct{ ExitCode *int }{&n}
	p.Status.InitContainerStatuses = []phase{g}
	app := phase{Name: "app", ImageID: c.Image, ContainerID: b.Runtime}
	app.State.Running = &struct{ StartedAt string }{"now"}
	p.Status.ContainerStatuses = []phase{app}
	if gate, _, e := running(p, c); e != nil || gate {
		t.Fatal(e)
	}
	p.Status.ContainerStatuses[0].ImageID = c.Gate
	if _, _, e := running(p, c); e == nil {
		t.Fatal("wrong runtime image")
	}
	p.Status.ContainerStatuses[0] = app
	p.Spec.HostNetwork = true
	if _, _, e := running(p, c); e == nil {
		t.Fatal("host")
	}
}
func TestRetire(t *testing.T) {
	n := metadata{UID: uuid(1)}
	if !emptyEvidence(uuid(1), uuid(2), n, nil) || emptyEvidence(uuid(9), uuid(2), n, nil) ||
		emptyEvidence(uuid(1), uuid(2), n, []podRecord{{metadata{UID: uuid(2)}}}) {
		t.Fatal("unsafe retirement")
	}
}
func TestMetricsNoSocket(t *testing.T) {
	var m telemetry
	m.begin(1)
	d := lease{Parent: 100, Grant: 1, Deadline: bootTime() + uint64(12*time.Second)}
	m.record(d, [2]counters{}, "trusted")
	m.record(d, [2]counters{{Drops: 4, Pass: 6}, {Pass: 5}}, "trusted")
	m.progress()
	m.end()
	out := httptest.NewRecorder()
	m.ServeHTTP(out, httptest.NewRequest("GET", "/metrics", nil))
	b := out.Body.String()
	for _, s := range []string{"trg31_agent_up 1", "trg31_agent_allowed_pods 1",
		"trg31_agent_packets_total{direction=\"ingress\"} 10", "trg31_agent_drops_total{direction=\"ingress\"} 4"} {
		if !strings.Contains(b, s) {
			t.Fatal(s, b)
		}
	}
}
func TestCompiledObject(t *testing.T) {
	path := os.Getenv("TRG31_TEST_ELF")
	if path == "" {
		t.Skip("use build.sh")
	}
	body, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(body)
	spec, e := object(path, hex.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	if binary.Size(lease{}) != 464 || binary.Size(counters{}) != 40 {
		t.Fatal("ABI")
	}
	for _, p := range spec.Programs {
		helpers := map[int64]bool{}
		for _, ins := range p.Instructions {
			if ins.IsBuiltinCall() {
				helpers[ins.Constant] = true
			}
		}
		if len(helpers) != 4 || !helpers[1] || !helpers[68] || !helpers[79] || !helpers[125] {
			t.Fatal(helpers)
		}
	}
	if _, e := object(path, "not-this-object"); e == nil {
		t.Fatal("object drift")
	}
}

func TestStagedApproval(t *testing.T) {
	for _, stage := range []string{"pending", "applied"} {
		c, b, r, n := fixture()
		r.Data["operational"] = stage
		p, e := transition(c, initial(c, b.Pod, b.Parent), b, r, n, false)
		if e != nil || p.Grant != 0 || p.Pending != 1 {
			t.Fatal("pending")
		}
		r.Data["operational"] = "applied"
		r.Received = 40
		n.Boot++
		g, e := transition(c, p, b, r, n, true)
		if e != nil || g.Grant != 1 || g.Pending != 0 || g.Deadline != p.Deadline || g.Received != 40 {
			t.Fatal("unsafe or deadlocked transition")
		}
		r.Data["operational"] = "failed"
		f, _ := transition(c, p, b, r, n, false)
		r.Data["operational"] = "pending"
		demoted, _ := transition(c, g, b, r, n, false)
		r.Data["operational"] = "applied"
		for _, terminal := range []lease{p.deny(), f, demoted} {
			x, _ := transition(c, terminal, b, r, n, true)
			if x.Pending != 0 || x.Grant != 0 {
				t.Fatal("re-opened terminal denial")
			}
		}
		r.Record += "changed"
		if x, e := transition(c, p, b, r, n, true); e == nil || x.Grant != 0 {
			t.Fatal("anchor substitution")
		}
	}
}

func TestChannelFence(t *testing.T) {
	c, b, r, _ := fixture()
	ata := assessment{}
	ata.Metadata.UID = b.Assessment
	ata.Metadata.Generation = 1
	ata.Status.ObservedGeneration = 1
	ata.Status.TrustState = "TRUSTED"
	ok := condition{"TRG31Applied", "True", "generation=4 operational=applied", 1}
	ata.Status.Conditions = []condition{ok}
	if !applied(ata, "4") || applied(ata, "5") {
		t.Fatal("generation condition")
	}
	ata.Status.Conditions = append(ata.Status.Conditions, ok)
	if applied(ata, "4") {
		t.Fatal("ambiguous proof")
	}
	meta := func(u, n string) metadata {
		return metadata{Name: n, Namespace: c.Namespace, ResourceVersion: "1", UID: u, Labels: map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}}
	}
	pub := cm{meta(r.UID, "trg31-decision"), r.Data}
	a := cm{meta(r.Anchor, "trg31-anchor"), map[string]string{}}
	record := map[string]any{"State": "TRUSTED", "Version": 1, "Generation": 4, "Issued": r.Data["decidedAt"], "Decided": r.Data["decidedAt"], "Expires": r.Data["expiresAt"],
		"Binding": map[string]string{"WorkloadUID": b.Workload, "AssessmentUID": b.Assessment, "Backend": "C", "Image": c.Image}}
	seal := func() { buf, _ := json.Marshal(record); a.Data["record"] = string(buf) }
	seal()
	if !fenced(c, ata, pub, a) || !unchanged(c, a, a) {
		t.Fatal("valid anchor rejected")
	}
	next := a
	next.Metadata.ResourceVersion = "2"
	if unchanged(c, a, next) {
		t.Fatal("race")
	}
	for key, value := range map[string]any{"Issued": "2025-12-31T23:59:59Z", "Version": 0, "State": "REVOKED", "Generation": 3, "Binding": nil} {
		old := record[key]
		record[key] = value
		seal()
		if fenced(c, ata, pub, a) {
			t.Fatal("invalid field", key)
		}
		record[key] = old
	}
	seal()
	delete(pub.Metadata.Labels, selector)
	if fenced(c, ata, pub, a) {
		t.Fatal("foreign authority")
	}
}
