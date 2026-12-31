// Isolated signed-decision-to-datapath experiment. Never uses the persistent
// pilot's objects. Attachments are live FDs scoped to one disposable Pod.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func checkRV(ok bool) {
	if !ok {
		panic("invalid experimental evidence")
	}
}
func env(key string) string {
	s := os.Getenv(key)
	if s == "" {
		panic("missing " + key)
	}
	return s
}
func trace(k string, fields map[string]any) {
	fields["k"] = k
	fields["ns"] = mono()
	fields["run"] = env("RUN")
	must(json.NewEncoder(os.Stdout).Encode(fields))
}
func exchange(ip string, port string, body string) string {
	c, e := net.DialTimeout("tcp4", net.JoinHostPort(ip, port), 2*time.Second)
	must(e)
	defer c.Close()
	must(c.SetDeadline(time.Now().Add(4 * time.Second)))
	_, e = fmt.Fprintln(c, body)
	must(e)
	reply, e := bufio.NewReader(c).ReadString('\n')
	must(e)
	return strings.TrimSuffix(reply, "\n")
}

func linksRV(cg cgroup, coll *ebpf.Collection) func() {
	var held []link.Link
	var ids []link.ID
	for i, n := range names {
		prog := coll.Programs[n]
		raw, e := link.AttachRawLink(link.RawLinkOptions{Target: int(cg.file.Fd()), Program: prog, Attach: hooks[i]})
		must(e)
		fd, e := unix.Dup(raw.FD())
		must(e)
		typed, e := link.NewFromFD(fd)
		must(e)
		must(raw.Close())
		inf, e := typed.Info()
		must(e)
		pi, e := prog.Info()
		must(e)
		id, ok := pi.ID()
		x := inf.Cgroup()
		checkRV(ok && inf.Program == id && x != nil && x.CgroupId == cg.parent && ebpf.AttachType(x.AttachType) == hooks[i])
		held = append(held, typed)
		ids = append(ids, inf.ID)
		trace("attach", map[string]any{"hook": n, "link": inf.ID, "program": id, "parent": cg.parent, "child": cg.child})
	}
	return func() {
		for i, l := range held {
			must(l.Close())
			absent := false
			for j := 0; j < 20; j++ {
				h, e := link.NewFromID(ids[i])
				if errors.Is(e, unix.ENOENT) {
					absent = true
					break
				}
				if e != nil {
					break
				}
				h.Close()
				time.Sleep(10 * time.Millisecond)
			}
			trace("close", map[string]any{"link": ids[i], "absent": absent})
		}
	}
}
func observeRV() {
	cfg := labConfig(env("PUBLIC"), env("SOURCE"))
	b := expectedBinding()
	checkRV(b.Image == cfg.Image)
	c := config{Namespace: cfg.Namespace, Assessment: env("RUN"), Workload: cfg.Workload, Image: cfg.Image, Gate: cfg.Image, Node: env("NODE"), Boot: env("BOOT")}
	checkRV(c.valid())
	a, e := newAPI(c)
	must(e)
	run := env("RUN")
	mode := env("MODE")
	checkRV(mode == "periodic" || mode == "watch")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wake := make(chan uint64, 1)
	if mode == "watch" {
		go a.watchWithdrawals(ctx, cfg, wake)
	}
	pod, cid := env("POD_UID"), "containerd://"+env("CID")
	cg, e := resolve(pod, cid)
	must(e)
	defer cg.file.Close()
	spec, e := object(objectFile, objectSHA)
	must(e)
	coll, e := ebpf.NewCollection(spec)
	must(e)
	defer coll.Close()
	q := &pins{policy: coll.Maps[grantName], counts: coll.Maps[countName]}
	current := initial(c, pod, cg.parent)
	must(q.policy.Update(uint32(0), &current, ebpf.UpdateNoExist))
	release := linksRV(cg, coll)
	defer release()
	counts := func() (v [2]counters) {
		for d := range v {
			must(q.counts.Lookup(uint32(d), &v[d]))
		}
		return
	}
	started, e := strconv.ParseUint(exchange(env("AUTH_IP"), "18183", env("CHALLENGE")), 10, 64)
	must(e)
	trace("plan", map[string]any{"at": started, "mode": mode, "object": objectSHA, "scope": cfg.ScopeHash()})
	bind := binding{Pod: pod, Assessment: b.AssessmentUID, Workload: b.WorkloadUID, Runtime: cid, Parent: cg.parent, Child: cg.child}
	// In this focused fixture the authority's SA UID identifies the grant
	// source. No synthetic Kubernetes action/eviction result is inferred.
	cycle := func(hint uint64) {
		begin := mono()
		first := readJournal(a, cfg)
		verify, e := resolve(pod, cid)
		must(e)
		verify.file.Close()
		checkRV(verify.parent == cg.parent && verify.child == cg.child)
		fresh := readJournal(a, cfg)
		received := mono()
		rec, e := cfg.Open(cfg.JournalUID, fresh.Data, time.Now())
		must(e)
		g := rec.Generation
		checkRV(rec.Binding == b && ((g == 1 && rec.State == "TRUSTED") || (g == 2 && rec.State == "REVOKED")))
		data := map[string]string{"image": b.Image, "backend": "C", "workloadUID": b.WorkloadUID, "assessmentUID": b.AssessmentUID,
			"generation": strconv.FormatUint(g, 10), "decidedAt": rec.Decided.UTC().Format(time.RFC3339Nano), "expiresAt": rec.Expires.UTC().Format(time.RFC3339Nano),
			"state": rec.State, "operational": "applied"}
		r := response{UID: cfg.JournalUID, Anchor: b.AssessmentUID, Record: fresh.Data["record"], Requested: begin, Received: received, Data: data}
		must(verifyJournal(cfg, first, fresh, r, time.Now()))
		next, e := transition(c, current, bind, r, sample(), true)
		must(e)
		checkRV(next.Generation == g && next.Grant == 2-g)
		v := counts()
		if current.Generation != g {
			if g == 2 {
				checkRV(current.Generation == 1 && current.Grant == 1 && current.Deadline > bootTime())
			}
			active, hi, e := q.replace(next)
			must(e)
			current = active
			trace("activation", map[string]any{"g": g, "hint": hint, "begin": begin, "t1": received, "lo": active.ActiveLo, "hi": hi, "before": v, "rv": fresh.Metadata.ResourceVersion, "boot_ns": bootTime(), "deadline": active.Deadline})
		} else {
			trace("poll", map[string]any{"g": g, "begin": begin, "end": received, "hint": hint})
		}
	}
	cycle(0)
	checkRV(current.Grant == 1)
	ips := map[string]string{}
	uids := map[string]string{}
	for _, role := range []string{"target", "client", "witness"} {
		ips[role] = env(strings.ToUpper(role) + "_IP")
		uids[role] = env(strings.ToUpper(role) + "_UID")
	}
	checkRV(uids["target"] == pod)
	body, e := json.Marshal(map[string]any{"ips": ips, "uids": uids, "at": started, "challenge": env("CHALLENGE"), "run": run})
	must(e)
	for _, role := range []string{"target", "client", "witness"} {
		checkRV(exchange(ips[role], "18182", string(body)) == "OK")
	}
	due := firstSlot32(time.Now())
	checkRV(mono() < started)
	end := started + 7800000000
	for current.Generation == 1 && mono() < end {
		tick := time.NewTimer(time.Until(due))
		select {
		case <-tick.C:
			due = advanceSlot32(due, time.Now())
			cycle(0)
		case stamp := <-wake:
			tick.Stop()
			cycle(stamp)
		}
	}
	checkRV(current.Generation == 2 && current.Grant == 0)
	prev := counts()
	lo := current.ActiveLo
	trace("counts", map[string]any{"lo": lo, "counts": prev})
	for mono() < end {
		time.Sleep(4 * time.Millisecond)
		v := counts()
		if v != prev {
			trace("counts", map[string]any{"lo": lo, "counts": v})
			prev = v
		}
		lo = mono()
	}
	var final lease
	must(q.policy.Lookup(uint32(0), &final))
	checkRV(final == current)
	trace("end", map[string]any{"counts": counts(), "generation": current.Generation, "grant": current.Grant})
}

func main() {
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(e)
	checkRV(strings.TrimSpace(string(boot)) == env("BOOT"))
	trace("start", map[string]any{"role": env("ROLE"), "utc": time.Now().UTC()})
	switch env("ROLE") {
	case "controller":
		authority()
	case "agent":
		observeRV()
	default:
		panic("wrong role")
	}
}
