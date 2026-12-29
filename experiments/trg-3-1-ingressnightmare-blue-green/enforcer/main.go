//go:build linux

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

type service struct {
	logs                 chan map[string]any
	abort                context.CancelFunc
	mu                   sync.Mutex
	watchLive, withdrawn bool
	metrics              telemetry
	cfg                  config
	spec                 *ebpf.CollectionSpec
	api                  *api
	marker               *os.File
	session              string
	seq                  uint64
	output               *json.Encoder
}

func (s *service) emit(q *pins, l lease, activeHi uint64, updated bool, reason string, proof ...*update) error {
	var totals [2]counters
	var series [24]counters
	for i := range series {
		if q.counts.Lookup(uint32(i), &series[i]) != nil {
			return reject
		}
		v := series[i]
		total := &totals[(i/4)%2]
		total.Pass += v.Pass + v.Simulated
		total.Drops += v.Drops
		if s.cfg.Mode == "E" {
			total.Syn += v.Syn
			total.Payload += v.Payload
			total.Other += v.Other
		}
	}
	var after lease
	if q.policy.Lookup(uint32(0), &after) != nil || l != after {
		return reject
	}
	if activeHi == 0 {
		activeHi = mono()
	}
	lo := mono()
	t := time.Now().UnixNano()
	hi := mono()
	b := bootTime()
	if l.ActiveLo > activeHi || activeHi > hi {
		return reject
	}
	s.seq++
	event := map[string]any{
		"session": s.session, "seq": s.seq, "backend": s.cfg.Mode, "role": "blue", "observation_only": s.cfg.Mode == "R", "counts": series, "phase": phaseName(l, b), "withdrawn_at_ns": l.Withdrawn, "drain_until_ns": l.Until, "peers_until_boot_ns": l.PeersUntil, "proxy_uid": text(l.ProxyUID), "backend_uid": text(l.BackendUID), "peers_sha256": hex.EncodeToString(l.Peers[:]), "anchor_uid": text(l.Anchor), "decision_uid": text(l.Decision), "node": s.cfg.Node, "boot_id": s.cfg.Boot,
		"assessment_uid": text(l.Assessment), "workload_uid": text(l.Workload), "pod_uid": text(l.Pod),
		"image": s.cfg.Image, "runtime_sha256": hex.EncodeToString(l.Runtime[:]),
		"generation": l.Generation, "cgroup_id": l.Parent, "app_cgroup_id": l.Child,
		"mono_ns": hi, "utc_ns": t, "mono_lo_ns": lo, "mono_hi_ns": hi, "boot_ns": b,
		"decided_at_ns": l.Issued, "requested_mono_ns": l.Requested, "received_mono_ns": l.Received,
		"active_lo_ns": l.ActiveLo, "active_hi_ns": activeHi, "deadline_boot_ns": l.Deadline,
		"pending": l.Pending == 1, "expires_at_ns": l.Expires, "applied": true, "updated": updated, "reason": reason,
		"allow": s.cfg.Mode == "R" || (l.Grant == 1 && b < l.Deadline), "expired": l.Generation > 0 && b >= l.Deadline,
	}
	if series[0].Frozen != 0 {
		event["kernel_latched"] = true
		event["phase"] = "isolated"
		if s.cfg.Mode == "E" {
			event["allow"] = false
		}
	}
	if len(proof) == 1 && proof[0] != nil {
		u := proof[0]
		event["anchor_rv"] = u.Map.Metadata.ResourceVersion
		event["source"] = u.Source
		event["event_generation"] = u.Record.Generation
		event["event_received_mono_ns"] = u.Received
		event["anchor_data_sha256"] = fmt.Sprintf("%x", hash(u.Map.Data))
		event["transition_bound"] = l.Generation == u.Record.Generation && l.Received == u.Received && l.Proof == hash(u.Map.Data)
	}
	for i, k := range []string{"ingress", "egress"} {
		v := totals[i]
		event[k+"_drops"] = v.Drops
		event[k+"_pass"] = v.Pass
		event[k+"_syn_drops"] = v.Syn
		event[k+"_payload_drops"] = v.Payload
		event[k+"_unclassified_drops"] = v.Other
	}
	s.metrics.path(l, series, activeHi, reason, updated)
	s.metrics.record(l, totals, reason)
	if s.logs == nil {
		return s.output.Encode(event)
	}
	select {
	case s.logs <- event:
		return nil
	default:
		s.abort()
		return reject
	}
}

func (s *service) apply(q *pins, old, next lease, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var currentState lease
	if q.policy.Lookup(uint32(0), &currentState) != nil {
		return reject
	}
	// Never overwrite a simultaneous change on the watch thread.
	if currentState != old {
		if currentState.Withdrawn != 0 || currentState.Grant == 0 {
			return nil
		}
		return reject
	}
	if !s.watchLive || (s.withdrawn && next.Withdrawn == 0) {
		next = next.deny()
		reason = "watch_fenced"
	}
	if next.Grant == 2 {
		var ctrl counters
		if q.counts.Lookup(uint32(0), &ctrl) != nil || ctrl.Frozen != 0 {
			next = next.deny()
			reason = "drain_closed"
		}
	}
	if next.Grant == 2 && (bootTime() >= old.PeersUntil || bootTime() >= next.PeersUntil || bootTime() >= next.Deadline) {
		next = next.deny()
		reason = "expired"
	}
	if old == next {
		return s.emit(q, old, 0, false, reason)
	}
	current, upper, e := q.replace(next)
	if e != nil {
		return e
	}
	return s.emit(q, current, upper, true, reason)
}

func (s *service) initial(ctx context.Context, p pod) error {
	// A first attachment is allowed only on a running controlled init.
	isGate, run, e := running(p, s.cfg)
	if e != nil || !isGate {
		return reject
	}
	if _, e = s.api.owner(ctx, p); e != nil {
		return e
	}
	current, e := s.api.reread(ctx, p)
	if e != nil {
		return e
	}
	gate, id, e := running(current, s.cfg)
	if e != nil || !gate || id != run {
		return reject
	}
	cg, e := resolve(p.Metadata.UID, run)
	if e != nil {
		return e
	}
	defer cg.file.Close()
	return attach(s.spec, s.cfg, p.Metadata.UID, cg.file, cg.parent)
}

func (s *service) syncPod(ctx context.Context, p pod) error {
	key := p.Metadata.UID
	if !uid.MatchString(key) {
		return reject
	}
	if _, e := os.Lstat(filepath.Join(pinBase, key)); os.IsNotExist(e) {
		if e = s.initial(ctx, p); e != nil {
			return e
		}
	}
	q, old, e := acquire(s.spec, s.cfg, key, false)
	if e != nil {
		return e
	}
	defer q.close()
	block := func(reason string) error { return s.apply(q, old, old.deny(), reason) }
	dep, e := s.api.owner(ctx, p)
	if e != nil {
		return block("owner_unknown")
	}
	gate, run, e := running(p, s.cfg)
	if e != nil {
		return block("runtime_unknown")
	}
	var ata assessment
	var answer response
	if !gate && old.Withdrawn == 0 {
		ata, answer, e = s.api.decision(ctx, s.received)
		if e != nil {
			if u, err := s.api.readWithdrawal(ctx); err == nil {
				return s.received(u)
			}
			return block("decision_unavailable")
		}
	}
	current, e := s.api.reread(ctx, p)
	if e != nil {
		return block("pod_unverified")
	}
	currentGate, currentRun, e := running(current, s.cfg)
	if e != nil || gate != currentGate || run != currentRun {
		return block("runtime_changed")
	}
	cg, e := resolve(key, run)
	if e != nil {
		return block("cgroup_missing")
	}
	defer cg.file.Close()
	if old.Parent != cg.parent || ctx.Err() != nil {
		return block("scope_changed")
	}
	if gate {
		// Write UID only after confirming the live init, active deny and both pinned links.
		if old.Grant != 0 || old.Pending != 0 {
			return block("init_reset")
		}
		if q.validate(cg.parent) != nil {
			return reject
		}
		var verified lease
		if q.policy.Lookup(uint32(0), &verified) != nil || verified != old || verified.Grant != 0 {
			return reject
		}
		if e = publish(s.marker, key, s.session); e != nil {
			return e
		}
		return s.apply(q, old, old, "gate_deny")
	}
	if old.Withdrawn != 0 && old.Grant == 0 {
		return block("isolated")
	}
	if old.Withdrawn == 0 && answer.Data["state"] != "TRUSTED" {
		if u, err := s.api.readWithdrawal(ctx); err == nil {
			return s.received(u)
		}
		return block("decision_rejected")
	}
	if old.Withdrawn != 0 {
		u, err := s.api.readWithdrawal(ctx)
		if err != nil {
			return block("withdrawal_unavailable")
		}
		if u.Record.Generation != old.Generation || hash(u.Map.Data) != old.Proof || old.Anchor != id(u.Map.Metadata.UID) {
			return s.received(u)
		}
	}
	peers, e := s.api.peers(ctx)
	if e != nil {
		return block("peers_unverified")
	}
	b := binding{key, ata.Metadata.UID, dep, run, cg.parent, cg.child}
	if old.Withdrawn != 0 {
		next, e := bindPeers(old, b, address(current), peers, bootTime())
		if e != nil || q.validate(cg.parent) != nil || ctx.Err() != nil {
			return block("drain_closed")
		}
		return s.apply(q, old, next, "drain_check")
	}
	// A verified, newer pending TRUSTED generation cannot extend the prior
	// permit, but does not by itself revoke that still-live permit.
	trusted := applied(ata, answer.Data["generation"])
	next, e := transition(s.cfg, old, b, answer, sample(), trusted)
	if e != nil {
		return block("decision_rejected")
	}
	if next.Pending == 1 && old.Grant == 1 && old.Generation < next.Generation && old.Deadline > bootTime() && old.Child == b.Child && old.Runtime == hash(run) && ata.Status.TrustState == "TRUSTED" {
		next = old
	}
	if next.Grant != 1 {
		return s.apply(q, old, next, "denied")
	}
	if q.validate(cg.parent) != nil || ctx.Err() != nil {
		return block("link_unverified")
	}
	next, e = bindPeers(next, b, address(current), peers, bootTime())
	if e != nil {
		return block("peers_changed")
	}
	return s.apply(q, old, next, "trusted")
}

// A label removed, Pod absent, API outage, process restart or graceful shutdown
// must not leave the previous user-space approval in force.
func (s *service) revokeAbsent(live map[string]bool, reason string) error {
	dirs, e := os.ReadDir(pinBase)
	if e != nil {
		return e
	}
	for _, d := range dirs {
		if !d.IsDir() || !uid.MatchString(d.Name()) || live[d.Name()] {
			continue
		}
		q, l, e := acquire(s.spec, s.cfg, d.Name(), false)
		if e != nil {
			continue
		} // foreign, incomplete or stale pins: do not touch.
		if l.Grant != 0 || l.Pending != 0 {
			e = s.apply(q, l, l.deny(), reason)
		}
		q.close()
		if e != nil {
			return e
		}
	}
	return nil
}

func (s *service) cycle(ctx context.Context) error {
	pods, e := s.api.list(ctx)
	s.metrics.begin(len(pods))
	defer s.metrics.end()
	if e != nil {
		s.metrics.err()
		return s.revokeAbsent(nil, "api_unavailable")
	}
	live := make(map[string]bool)
	for _, p := range pods {
		key := p.Metadata.UID
		if !uid.MatchString(key) || live[key] {
			return s.revokeAbsent(nil, "ambiguous_pod")
		}
		live[key] = true
	}
	if e = s.revokeAbsent(live, "absent"); e != nil {
		return e
	}
	for _, p := range pods {
		if s.syncPod(ctx, p) != nil {
			s.metrics.err()
			delete(live, p.Metadata.UID)
			fmt.Fprintln(os.Stderr, "target not verified; marker withheld")
		}
		s.metrics.progress()
	}
	return s.revokeAbsent(live, "validation_failed")
}

func (s *service) run(ctx context.Context) error {
	if os.Geteuid() != 0 || checkFS(bpffs, unix.BPF_FS_MAGIC) != nil || checkFS(cgRoot, unix.CGROUP2_SUPER_MAGIC) != nil || secureDir(gates) != nil {
		return reject
	}
	dir, e := os.Open(gates)
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return e
	}
	s.marker = dir
	if e = os.Mkdir(pinBase, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if secureDir(pinBase) != nil {
		return reject
	}
	// Do not hold the commit lock waiting for the log consumer.
	ctx, abort := context.WithCancel(ctx)
	s.abort = abort
	s.logs = make(chan map[string]any, 128)
	flushed := make(chan struct{})
	go func() {
		defer close(flushed)
		for event := range s.logs {
			if s.output.Encode(event) != nil {
				abort()
				return
			}
		}
	}()
	defer func() {
		abort()
		close(s.logs)
		select {
		case <-flushed:
		case <-time.After(time.Second):
		}
	}()
	if e = s.revokeAbsent(nil, "startup"); e != nil {
		return e
	}
	defer s.revokeAbsent(nil, "shutdown")
	s.api, e = newAPI(s.cfg)
	if e != nil {
		return e
	}
	httpServer, e := s.metrics.listen()
	if e != nil {
		return e
	}
	defer httpServer.Close()
	watchCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.watch(watchCtx) }()
	defer func() { stop(); <-done }()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		call, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		e = s.cycle(call)
		cancel()
		if e != nil {
			return e
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
	return nil
}

func execute(args []string) error {
	c, e := environment()
	if e != nil {
		return e
	}
	file, expected := objectFile, objectSHA
	if c.Mode == "R" {
		file, expected = "/trg31r.o", observerSHA
	}
	spec, e := object(file, expected)
	if e != nil {
		return e
	}
	session, e := os.ReadFile("/proc/sys/kernel/random/uuid")
	if e != nil {
		return e
	}
	s := &service{cfg: c, spec: spec, session: strings.TrimSpace(string(session)), output: json.NewEncoder(os.Stdout)}
	if !uid.MatchString(s.session) {
		return reject
	}
	switch {
	case (len(args) == 2 || (len(args) == 3 && args[2] == "stream")) && args[0] == "observe":
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			q, l, e := acquire(spec, c, args[1], true)
			if e != nil {
				return e
			}
			e = s.emit(q, l, 0, false, "observer")
			q.close()
			if e != nil || len(args) == 2 {
				return e
			}
			<-ticker.C
		}
	case len(args) == 3 && args[0] == "retire":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.retire(ctx, args[1], args[2])
	case len(args) == 1 && args[0] == "run":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return s.run(ctx)
	}
	return reject
}
func main() {
	if execute(os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "trg-agent: stopped, no proof issued by this operation")
		os.Exit(1)
	}
}
