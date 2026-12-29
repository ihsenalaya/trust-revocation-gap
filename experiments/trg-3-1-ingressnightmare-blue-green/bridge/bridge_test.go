// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	adm "k8s.io/api/admission/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

type bridgePlan struct {
	Run         string
	Start       int64 `json:"start_ns"`
	Mode, Scope string
	External    bool
}
type bridgeAck struct {
	Run, Pool, Action string
	Seq               int
	At                int64 `json:"at_ns"`
}

func report(stage string, d map[string]any) {
	if d == nil {
		d = map[string]any{}
	}
	d["bridge"] = stage
	d["clock"] = clock()
	b, e := json.Marshal(d)
	if e != nil {
		panic(e)
	}
	fmt.Println(string(b))
}
func waitFile(t *testing.T, path string, end int64, value any) {
	t.Helper()
	for clock().MonoHi < end {
		b, e := os.ReadFile(path)
		if e == nil && json.Unmarshal(b, value) == nil {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("missing or late file")
}
func complete(t *testing.T, root string) int64 {
	in, e := os.Open(filepath.Join(root, "generator.jsonl"))
	must(t, e)
	defer in.Close()
	scan := bufio.NewScanner(in)
	i := 0
	for scan.Scan() {
		var ev struct {
			Kind string
			Data struct {
				ID, Pool, Stage string
				Index, Status   int
				End             int64 `json:"end_ns"`
			}
		}
		if json.Unmarshal(scan.Bytes(), &ev) != nil || ev.Data.ID != "L000" {
			continue
		}
		d := ev.Data
		if ev.Kind == "beat" {
			need(t, d.Index == i, "long sequence")
			i++
		}
		if ev.Kind == "result" {
			need(t, i == 49 && d.Pool == "blue" && d.Status == 200 && d.Stage == "done" && d.End > 0, "long delivery")
			return d.End
		}
	}
	t.Fatal("long request not complete")
	return 0
}
func TestBridge(t *testing.T) {
	need(t, os.Getenv("TRG_BG_TEST") == "bridge" && os.Getenv("KUBECONFIG") == "/dev/null" && os.Getenv("KUBERNETES_SERVICE_HOST") == "", "isolation")
	existing := false
	env := &envtest.Environment{UseExistingCluster: &existing, BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"), CRDDirectoryPaths: []string{"../../config/crd/bases"}, ErrorIfCRDPathMissing: true}
	cfg, e := env.Start()
	if e != nil {
		_ = env.Stop()
		t.Fatal(e)
	}
	defer func() { must(t, env.Stop()) }()
	target, e := url.Parse(cfg.Host)
	must(t, e)
	need(t, target.Scheme == "https" && net.ParseIP(target.Hostname()).IsLoopback() && net.ParseIP(env.ControlPlane.Etcd.URL.Hostname()).IsLoopback(), "nonlocal control plane")
	ctx, cancel := context.WithTimeout(context.Background(), 145*time.Second)
	defer cancel()
	cl, e := direct(cfg)
	must(t, e)
	empty := func() {
		var nodes core.NodeList
		var pods core.PodList
		must(t, cl.List(ctx, &nodes))
		must(t, cl.List(ctx, &pods))
		need(t, len(nodes.Items)+len(pods.Items) == 0, "unexpected nodes or pods")
	}
	empty()
	must(t, cl.Create(ctx, &core.Namespace{ObjectMeta: m.ObjectMeta{Name: namespace}}))
	pub, priv, e := ed25519.GenerateKey(nil)
	must(t, e)
	c := &control{Client: cl, key: pub, clock: time.Now, backend: "E", a: imageA, b: imageB, gate: os.Getenv("GATE"), bench: os.Getenv("BENCH")}
	time.Sleep(3 * time.Second)
	a, podA := sample(t, ctx, c, blue)
	b, podB := sample(t, ctx, c, green)
	server := httptest.NewTLSServer(c)
	defer server.Close()
	private, script := os.Getenv("PRIVATE"), os.Getenv("BENCH_SCRIPT")
	root := filepath.Join(private, "traffic")
	command := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/usr/bin/python3", append([]string{"-I", "-B", "-S", script}, args...)...)
	}
	proc := command("external", filepath.Join(private, "tls"), root, "switch")
	out, e := os.OpenFile(filepath.Join(private, "bench.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(t, e)
	defer out.Close()
	proc.Stdout = out
	proc.Stderr = out
	must(t, proc.Start())
	waited := false
	defer func() {
		if !waited {
			_ = proc.Wait()
		}
	}()
	var plan bridgePlan
	waitFile(t, filepath.Join(root, "plan.json"), clock().MonoHi+2e9, &plan)
	c.run = plan.Run
	need(t, c.valid() && plan.Mode == "switch" && plan.Scope == "loopback-relays-no-kubernetes" && plan.External && plan.Start > clock().MonoHi, "plan")
	report("start", map[string]any{"run_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(plan.Run))), "start_ns": plan.Start})
	scope := scope{c.run, namespace, a, b, hash("coupled synthetic fixture, no running Pods"), true}
	var src *core.ConfigMap
	var first record
	due := func(s int64) int64 { return plan.Start + s*1e9 }
	wait := func(s int64) {
		for {
			left := due(s) - clock().MonoLo
			if left <= 0 {
				return
			}
			time.Sleep(time.Duration(left))
		}
	}
	issueAt := func(s int64, mode string) {
		next, e := issue(scope, mode, time.Now(), priv.Seed())
		must(t, e)
		report("issue", map[string]any{"s": s, "mode": mode})
		if src == nil {
			src = next
			must(t, cl.Create(ctx, src))
		} else {
			src.Data = next.Data
			must(t, cl.Update(ctx, src))
		}
		report("published", map[string]any{"s": s, "mode": mode})
		must(t, c.step(ctx, blue))
		must(t, c.step(ctx, green))
	}
	admit := func(s int64, side string, p *core.Pod, allow bool) {
		raw, e := json.Marshal(p)
		must(t, e)
		q := &adm.AdmissionRequest{UID: "coupled-review", Namespace: namespace, Operation: adm.Create, Object: runtime.RawExtension{Raw: raw}, Resource: m.GroupVersionResource{Version: "v1", Resource: "pods"}, Kind: m.GroupVersionKind{Version: "v1", Kind: "Pod"}}
		q.UserInfo.Username = "system:serviceaccount:kube-system:replicaset-controller"
		v, e := json.Marshal(adm.AdmissionReview{TypeMeta: m.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"}, Request: q})
		must(t, e)
		resp, e := server.Client().Post(server.URL+"/validate", "application/json", bytes.NewReader(v))
		must(t, e)
		defer resp.Body.Close()
		var review adm.AdmissionReview
		must(t, json.NewDecoder(resp.Body).Decode(&review))
		r := review.Response
		need(t, resp.StatusCode == 200 && r != nil && r.UID == q.UID && r.Allowed == allow, "admission")
		if !allow {
			need(t, r.Result != nil && r.Result.Message == "TRG BG: authorization", "refusal cause")
		}
		report("guard", map[string]any{"s": s, "side": side, "allowed": allow})
	}
	verify := func(s int64, iso string, guard bool) {
		fa, e := c.read(ctx, blue)
		must(t, e)
		fb, e := c.read(ctx, green)
		must(t, e)
		for _, f := range []*snapshot{fa, fb} {
			need(t, confirmed(f, f.old) && f.out.Data["operational"] == "applied", "confirmation")
		}
		x, y := fa.old, fb.old
		need(t, c.allowed(fb, c.clock()) && x.Isolation == iso && c.allowed(fa, c.clock()) == (iso == "open"), "lease")
		if iso != "open" {
			need(t, string(x.State) == "REVOKED", "withdrawal")
			if first.Generation == 0 {
				first = x
			}
			need(t, x.Withdrawn == first.Withdrawn && x.DrainUntil == first.DrainUntil, "extended withdrawal")
			if s == 39 {
				limit, e := time.Parse(time.RFC3339Nano, first.DrainUntil)
				must(t, e)
				need(t, time.Now().Before(limit), "late full")
			}
		}
		report("confirmed", map[string]any{"s": s, "blue": x.State, "green": y.State, "a": x.Generation, "b": y.Generation, "isolation": iso,
			"green_expires": y.Expires.UnixNano(), "blue_expires": x.Expires.UnixNano()})
		if guard {
			admit(s, blue, &podA, iso == "open")
			admit(s, green, &podB, true)
		}
	}
	send := func(s int64, n int, action, pool string) {
		report("intent", map[string]any{"s": s, "seq": n, "action": action})
		must(t, command("command", root, c.run, fmt.Sprint(n), action).Run())
		var ack bridgeAck
		waitFile(t, filepath.Join(root, "acks", fmt.Sprintf("%06d.json", n)), due(s+1), &ack)
		need(t, ack.Run == c.run && ack.Seq == n && ack.Action == action && ack.Pool == pool && ack.At >= due(s) && ack.At < due(s+1), "acknowledgment")
		report("ack", map[string]any{"s": s, "seq": n, "action": action, "pool": pool, "at_ns": ack.At})
	}
	issueAt(-1, "prepare")
	verify(-1, "open", true)
	need(t, clock().MonoHi < plan.Start, "late start")
	for i := int64(0); i <= 28; i += 4 {
		wait(i)
		issueAt(i, "prepare")
		verify(i, "open", false)
	}
	wait(30)
	issueAt(30, "drain")
	verify(30, "drain", true)
	send(30, 1, "revoke", "blue")
	wait(33)
	verify(33, "drain", true)
	send(33, 2, "switch", "green")
	wait(34)
	issueAt(34, "drain")
	verify(34, "drain", false)
	wait(39)
	end := complete(t, root)
	need(t, end >= due(37) && end <= due(39), "long time")
	report("drained", map[string]any{"end_ns": end, "beats": 49})
	issueAt(39, "full")
	verify(39, "full", true)
	for i := int64(43); i <= 107; i += 4 {
		wait(i)
		issueAt(i, "full")
		verify(i, "full", false)
		if i == 43 {
			wait(45)
			verify(45, "full", true)
			send(45, 3, "retire", "green")
		}
	}
	wait(110)
	verify(110, "full", true)
	e = proc.Wait()
	waited = true
	must(t, e)
	empty()
	report("closed", map[string]any{"nodes": 0, "pods": 0})
}
