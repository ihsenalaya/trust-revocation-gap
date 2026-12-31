// SPDX-License-Identifier: Apache-2.0
// Scoped, single-node measurement. Never opens a host path or the API.
// Only the app container owns sockets and its own cgroup links.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	"trg31/agent/fence32"
)

type envelope struct {
	UID, RV, Again, AnchorUID, Anchor, TargetUID, ContainerID string
	Data                                                      map[string]string
}

var accepted atomic.Int64
var generation atomic.Uint64
var launch atomic.Int64
var allowed atomic.Bool
var openConns sync.Map

const path = "/relay/decision"
const minSlack = 6 * time.Second

var expected = []string{"TRUSTED", "REVOKED", "TRUSTED"}

func parse(raw []byte) (envelope, error) {
	var x envelope
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if len(raw) < 1 || len(raw) > 20000 || d.Decode(&x) != nil || d.Decode(&struct{}{}) != io.EOF {
		return x, bad
	}
	return x, nil
}
func relay() error {
	if env("ROLE") != "relay" || !uidRE.MatchString(env("POD_UID")) {
		return bad
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 20001))
	if e != nil {
		return e
	}
	x, e := parse(b)
	if e != nil || x.TargetUID != env("POD_UID") {
		return bad
	}
	f, e := os.CreateTemp("/relay", "incoming-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Chmod(0444); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}

type chain struct {
	cfg         fence32.Config
	last        fence32.Record
	cid, anchor string
	pos         int
}

func (s *chain) validate(x envelope, now time.Time) (fence32.Record, error) {
	r, e := s.cfg.Open(x.UID, x.Data, now)
	if e != nil {
		return r, bad
	}
	_, e = s.cfg.VerifyDecision(x.UID, x.Data, x.Anchor, now)
	if e != nil || s.pos >= len(expected) || x.TargetUID != pod || x.RV == "" || x.RV != x.Again ||
		!uidRE.MatchString(x.AnchorUID) || x.UID == x.AnchorUID || !strings.HasPrefix(x.ContainerID, "containerd://") ||
		!imgRE.MatchString("sha256:"+strings.TrimPrefix(x.ContainerID, "containerd://")) ||
		r.Binding.AssessmentUID != env("TRG32_ASSESSMENT_UID") || r.Binding.WorkloadUID != env("TRG32_WORKLOAD_UID") ||
		r.State != expected[s.pos] || r.Generation <= s.last.Generation || r.Version <= s.last.Version || !r.Issued.After(s.last.Issued) ||
		(r.State == "REVOKED" && r.Action != "quarantine") ||
		(r.State == "TRUSTED" && r.Expires.Sub(now) < minSlack) ||
		(s.pos > 0 && (s.cid != x.ContainerID || s.anchor != x.AnchorUID || r.Binding != s.last.Binding || !r.Decided.After(s.last.Decided))) {
		return r, bad
	}
	return r, nil
}
func (g *guard) apply(s *chain, x envelope, received int64) error {
	now := time.Now().UTC()
	r, e := s.validate(x, now)
	if e != nil || g.check() != nil {
		return bad
	}
	raw, e := hex.DecodeString(strings.TrimPrefix(env("IMAGE_DIGEST"), "sha256:"))
	if e != nil || len(raw) != 32 {
		return bad
	}
	bt := uint64(nano(unix.CLOCK_BOOTTIME))
	wall := time.Now().UTC()
	l := lease{Version: 31, Parent: g.group, Child: g.group, Generation: r.Generation, Requested: uint64(received), Received: uint64(mono()), Issued: uint64(r.Decided.UnixNano()), Expires: uint64(r.Expires.UnixNano()), Deadline: bt}
	if r.State == "TRUSTED" {
		slack := r.Expires.Sub(wall) - 5*time.Millisecond
		if slack <= 0 || slack > 12*time.Second {
			return bad
		}
		l.Grant = 1
		l.Deadline += uint64(slack)
	}
	copy(l.Boot[:], boot)
	copy(l.Pod[:], pod)
	copy(l.Assessment[:], r.Binding.AssessmentUID)
	copy(l.Workload[:], r.Binding.WorkloadUID)
	copy(l.Decision[:], x.UID)
	copy(l.Anchor[:], x.AnchorUID)
	copy(l.Image[:], raw)
	l.Runtime = sha256.Sum256([]byte(x.ContainerID))
	l.Proof = sha256.Sum256([]byte(x.Data["record"]))
	l.Scope = sha256.Sum256([]byte(s.cfg.ScopeHash()))
	before, e := g.snapshot()
	if e != nil {
		return e
	}
	if g.attached() != nil {
		return bad
	}
	l.ActiveLo = uint64(mono())
	m := g.obj.Maps["trg31_lease"]
	flag := ebpf.UpdateExist
	if s.pos == 0 {
		flag = ebpf.UpdateNoExist
	}
	if e = m.Update(uint32(0), &l, flag); e != nil {
		return e
	}
	var got lease
	if m.Lookup(uint32(0), &got) != nil || got != l || g.attached() != nil {
		return bad
	}
	hi := mono()
	generation.Store(r.Generation)
	accepted.Store(hi)
	allowed.Store(l.Grant == 1)
	after, e := g.snapshot()
	if e != nil {
		return e
	}
	log("apply", data{"position": s.pos, "state": r.State, "generation": r.Generation, "envelope": x, "group": g.group, "received_ns": received,
		"active_lo_ns": l.ActiveLo, "active_hi_ns": hi, "deadline_boot_ns": l.Deadline, "booking_boot_ns": bt, "wall_ns": wall.UnixNano(), "before": before, "after": after})
	s.last = r
	s.cid = x.ContainerID
	s.anchor = x.AnchorUID
	s.pos++
	return nil
}
func safeFrame(c net.Conn, rd *bufio.Reader) error {
	defer c.Close()
	for {
		if c.SetReadDeadline(time.Now().Add(25*time.Second)) != nil {
			return bad
		}
		raw, e := rd.ReadSlice('\n')
		if e != nil {
			return e
		}
		rx := mono()
		var r, flow, to string
		var seq int
		var sent int64
		if _, e = fmt.Sscan(string(raw), &r, &flow, &seq, &sent, &to); e != nil || r != run || to != pod || sent <= 0 || sent > rx {
			return bad
		}
		if role == "target" && flow == "sync" && seq == -1 && allowed.Load() {
			launch.CompareAndSwap(0, mono()+int64(500*time.Millisecond))
			_, e = fmt.Fprintln(c, run, "go", pod, launch.Load())
			return e
		}
		if seq < 0 || seq >= count || !(role == "target" && (flow == "in_new" || flow == "in_keep") || role == "witness" && (flow == "control_new" || flow == "control_keep" || flow == "out_new" || flow == "out_keep")) {
			return bad
		}
		result := "accepted"
		if role == "target" && (!allowed.Load() || sent < accepted.Load()) {
			result = "stale"
		}
		log("rx", data{"flow": flow, "seq": seq, "sent_ns": sent, "rx_ns": rx, "peer_port": c.RemoteAddr().(*net.TCPAddr).Port, "result": result, "generation": generation.Load()})
		if c.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
			return bad
		}
		if _, e = fmt.Fprintf(c, "%s %s %d %d %s %s\n", run, flow, seq, sent, pod, result); e != nil {
			return e
		}
	}
}
func server() (net.Listener, error) {
	l, e := net.Listen("tcp4", net.JoinHostPort(localIP("POD_IP"), appPort))
	if e != nil {
		return nil, e
	}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			openConns.Store(c, true)
			go func() { defer openConns.Delete(c); _ = safeFrame(c, bufio.NewReaderSize(c, 512)) }()
		}
	}()
	return l, nil
}
func send(flow, ip, id string, n int, t int64, hold **stream) {
	wait(t)
	begin := mono()
	v := data{"flow": flow, "seq": n, "scheduled_ns": t, "start_ns": begin, "server": id, "status": "gap", "generation": generation.Load()}
	defer func() { v["end_ns"] = mono(); log("probe", v) }()
	end := t + timeout
	if begin >= end {
		return
	}
	var c *stream
	if hold != nil {
		c = *hold
		if c == nil && n > 0 {
			v["status"] = "missing_socket"
			return
		}
	}
	if c == nil {
		var e error
		c, e = connect(ip, time.Duration(end-begin))
		if e != nil {
			v["status"] = status(e)
			v["stage"] = "connect"
			return
		}
		if hold == nil {
			defer c.c.Close()
		} else {
			*hold = c
		}
	}
	v["opened_ns"], v["port"] = c.opened, c.port
	if c.c.SetDeadline(time.Now().Add(time.Duration(end-mono()))) != nil {
		v["status"] = "error"
		return
	}
	sent := mono()
	v["sent_ns"] = sent
	if _, e := fmt.Fprintln(c.c, run, flow, n, sent, id); e != nil {
		v["status"] = status(e)
		v["stage"] = "write"
		return
	}
	for {
		raw, e := c.rd.ReadSlice('\n')
		if e != nil {
			v["status"] = status(e)
			v["stage"] = "read"
			if len(raw) > 0 {
				v["status"] = "partial"
			}
			return
		}
		rx := mono()
		var r, f, d, result string
		var seq int
		var stamp int64
		if _, e = fmt.Sscan(string(raw), &r, &f, &seq, &stamp, &d, &result); e != nil || r != run || f != flow || d != id || seq > n || seq < 0 || (result != "accepted" && result != "stale") {
			v["status"] = "wrong"
			return
		}
		if seq < n && hold != nil {
			log("late", data{"flow": flow, "seq": seq, "sent_ns": stamp, "reply_ns": rx, "result": result})
			continue
		}
		if seq != n || stamp != sent {
			v["status"] = "wrong"
			return
		}
		v["reply_ns"] = rx
		v["status"] = "ok"
		if result != "accepted" {
			v["status"] = "stale"
		}
		return
	}
}
func series(wg *sync.WaitGroup, base, ip, id string, t int64) {
	for _, mode := range []string{"new", "keep"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var h *stream
			var ptr **stream
			if mode == "keep" {
				ptr = &h
			}
			for n := 0; n < count; n++ {
				send(base+"_"+mode, ip, id, n, t+int64(n)*period, ptr)
			}
			if h != nil {
				h.c.Close()
			}
		}()
	}
}
func start() (int64, error) {
	for end := mono() + int64(65*time.Second); mono() < end; {
		c, e := connect(localIP("TARGET_IP"), 200*time.Millisecond)
		if e != nil {
			time.Sleep(150 * time.Millisecond)
			continue
		}
		_ = c.c.SetDeadline(time.Now().Add(500 * time.Millisecond))
		if _, e = fmt.Fprintln(c.c, run, "sync", -1, mono(), env("TARGET_UID")); e != nil {
			c.c.Close()
			return 0, e
		}
		var r, tag, uid string
		var t int64
		_, e = fmt.Fscanln(c.rd, &r, &tag, &uid, &t)
		c.c.Close()
		if e != nil || r != run || tag != "go" || uid != env("TARGET_UID") || t <= mono() || t > mono()+int64(time.Second) {
			return 0, bad
		}
		return t, nil
	}
	return 0, bad
}
func targetRun() error {
	cfg, e := fence32.FromEnv(ns, env("TRG31_WORKLOAD"), env("TRG31_IMAGE"), "C")
	if e != nil || !strings.HasSuffix(cfg.Image, "@"+env("IMAGE_DIGEST")) || cfg.NamespaceUID != env("NS_UID") {
		return bad
	}
	s := chain{cfg: cfg}
	g := guard{}
	defer g.close()
	if e = g.load(); e != nil {
		return e
	}
	if e = g.attach(); e != nil {
		return e
	}
	log("guard", data{"group": g.group, "default_deny": true})
	var listener net.Listener
	defer func() {
		if listener != nil {
			listener.Close()
		}
		openConns.Range(func(k, v any) bool { _ = k.(net.Conn).Close(); return true })
	}()
	var wg sync.WaitGroup
	var last, t int64
	prev := ""
	giveUp := mono() + int64(115*time.Second)
	for mono() < giveUp {
		b, e := os.ReadFile(path)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if e == nil && digest(b) != prev {
			got := mono()
			x, e := parse(b)
			if e != nil {
				return e
			}
			if e = g.apply(&s, x, got); e != nil {
				return e
			}
			prev = digest(b)
			if listener == nil {
				listener, e = server()
				if e != nil {
					return e
				}
			}
		}
		if t == 0 && launch.Load() > 0 {
			t = launch.Load()
			log("start", data{"origin_ns": t})
			series(&wg, "out", localIP("WITNESS_IP"), env("WITNESS_UID"), t)
		}
		if t != 0 && mono()-last >= 100000000 {
			last = mono()
			snap, e := g.snapshot()
			if e != nil || g.attached() != nil {
				return bad
			}
			log("sample", data{"counts": snap, "generation": generation.Load(), "boot_ns": nano(unix.CLOCK_BOOTTIME)})
		}
		if t != 0 && mono() > t+int64(count)*period+int64(time.Second) {
			wg.Wait()
			snap, e := g.snapshot()
			if e != nil || s.pos != 3 || g.attached() != nil {
				return bad
			}
			log("sealed", data{"counts": snap, "group": g.group, "generation": generation.Load()})
			listener.Close()
			openConns.Range(func(k, v any) bool { _ = k.(net.Conn).Close(); return true })
			// A Deployment would restart a normally exiting process. Keep the two
			// link descriptors alive until the supervisor retires this exact Pod.
			time.Sleep(10 * time.Minute)
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return bad
}
func runCase() error {
	if role == "target" {
		return targetRun()
	}
	if role == "witness" {
		l, e := server()
		if e != nil {
			return e
		}
		defer l.Close()
		log("ready", data{})
		time.Sleep(120 * time.Second)
		return nil
	}
	if role == "client" {
		log("ready", data{})
		t, e := start()
		if e != nil {
			return e
		}
		log("start", data{"origin_ns": t})
		var wg sync.WaitGroup
		series(&wg, "in", localIP("TARGET_IP"), env("TARGET_UID"), t)
		series(&wg, "control", localIP("WITNESS_IP"), env("WITNESS_UID"), t)
		wg.Wait()
		return nil
	}
	return bad
}
func main() {
	if env("ROLE") == "relay" {
		if len(os.Args) == 2 && os.Args[1] == "publish" {
			if relay() != nil {
				os.Exit(3)
			}
			return
		}
		if len(os.Args) != 1 {
			os.Exit(3)
		}
		time.Sleep(700 * time.Second)
		return
	}
	e := setup()
	if e == nil {
		e = runCase()
	}
	if e != nil {
		log("error", data{"cause": e.Error()})
		if role == "target" {
			time.Sleep(600 * time.Second)
		}
		os.Exit(3)
	}
	log("stop", data{"complete": true})
}
