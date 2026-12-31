// SPDX-License-Identifier: Apache-2.0
// AKS isolated calibration. The only possible attachment target is this
// process's private, non-root, single-process cgroup v2 leaf. No pinning.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed trg31.o
var elf []byte
var bad = errors.New("unverified traffic calibration")
var uidRE = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var runRE = regexp.MustCompile("^trg32-gen-[au]-[0-9]{2}$")
var imgRE = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var env = os.Getenv
var run, role, pod, ns, boot, object string
var stdout = json.NewEncoder(os.Stdout)
var printMu sync.Mutex
var event uint64

type data = map[string]any

const (
	appPort  = "18181"
	ctrlPort = "18182"
	period   = int64(200 * time.Millisecond)
	timeout  = int64(130 * time.Millisecond)
	count    = 40
)

func nano(id int32) int64 {
	var ts unix.Timespec
	if unix.ClockGettime(id, &ts) != nil {
		panic(bad)
	}
	return ts.Nano()
}
func mono() int64 { return nano(unix.CLOCK_MONOTONIC) }
func wait(t int64) {
	if n := t - mono(); n > 0 {
		time.Sleep(time.Duration(n))
	}
}
func log(kind string, v data) {
	printMu.Lock()
	defer printMu.Unlock()
	event++
	v["event"], v["index"], v["run"], v["role"], v["uid"] = kind, event, run, role, pod
	v["lo_ns"] = mono()
	v["utc_ns"] = time.Now().UnixNano()
	v["hi_ns"] = mono()
	if stdout.Encode(v) != nil {
		os.Exit(3)
	}
}
func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func localIP(key string) string {
	ip := net.ParseIP(env(key))
	if ip == nil || ip.To4() == nil || !ip.IsPrivate() || ip.String() != env(key) {
		return ""
	}
	return ip.String()
}
func setup() error {
	run, role, pod, ns, object = env("RUN"), env("ROLE"), env("POD_UID"), env("NS"), digest(elf)
	raw, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	boot = strings.TrimSpace(string(raw))
	if e != nil || !uidRE.MatchString(boot) || boot != env("BOOT_ID") || !runRE.MatchString(run) || !uidRE.MatchString(pod) ||
		!uidRE.MatchString(env("NODE_UID")) || !uidRE.MatchString(env("NS_UID")) || !imgRE.MatchString(env("IMAGE_DIGEST")) ||
		(ns != "trg31-hc-a" && ns != "trg31-hc-u") || os.Getpid() != 1 || localIP("POD_IP") == "" {
		return bad
	}
	if role != "witness" && (localIP("WITNESS_IP") == "" || localIP("WITNESS_IP") == localIP("POD_IP") || !uidRE.MatchString(env("WITNESS_UID"))) {
		return bad
	}
	if role == "client" && (localIP("TARGET_IP") == "" || localIP("TARGET_IP") == localIP("POD_IP") || localIP("TARGET_IP") == localIP("WITNESS_IP") || !uidRE.MatchString(env("TARGET_UID"))) {
		return bad
	}
	offsets, e := os.ReadFile("/proc/self/timens_offsets")
	if e != nil {
		return bad
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(offsets)), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "0" || f[2] != "0" || seen[f[0]] {
			return bad
		}
		seen[f[0]] = true
	}
	if !seen["monotonic"] || !seen["boottime"] {
		return bad
	}
	log("identity", data{"boot": boot, "ns": ns, "ns_uid": env("NS_UID"), "node_uid": env("NODE_UID"), "image": env("IMAGE_DIGEST"), "elf": object, "offsets_zero": true})
	return nil
}

// Signed lab actions are precommitted, not a live controller measurement.
type command struct {
	Message   string
	Signature string
}

var states = []string{"TRUSTED", "REVOKED", "TRUSTED"}
var offsets = []int64{0, 2500, 5500}

func message(i int, group uint64, nonce string) string {
	return commandText(i, group, nonce, pod, env("WITNESS_UID"))
}
func verify(pub ed25519.PublicKey, cmd command, i int, group uint64, nonce string) bool {
	if i < 0 || i >= 3 || len(pub) != 32 || len(nonce) != 64 || cmd.Message != message(i, group, nonce) {
		return false
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(cmd.Signature)
	return e == nil && len(sig) == 64 && base64.StdEncoding.EncodeToString(sig) == cmd.Signature && ed25519.Verify(pub, []byte(cmd.Message), sig)
}

type lease struct {
	Version, Parent, Child, Generation, Deadline, Issued, Expires, ActiveLo, Grant, Requested, Received, Pending uint64
	Scope, Runtime, Proof, Image                                                                                 [32]byte
	Boot, Pod, Assessment, Workload, Decision, Anchor                                                            [40]byte
}
type counts struct{ Drops, Pass, Syn, Payload, Other uint64 }
type guard struct {
	root  *os.File
	group uint64
	obj   *ebpf.Collection
	links []link.Link
	last  uint64
}

func (g *guard) close() {
	for _, l := range g.links {
		l.Close()
	}
	if g.obj != nil {
		g.obj.Close()
	}
	if g.root != nil {
		g.root.Close()
	}
}
func (g *guard) check() error {
	self, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || strings.TrimSpace(string(self)) != "0::/" {
		return bad
	}
	tasks, e := os.ReadFile("/sys/fs/cgroup/cgroup.procs")
	if e != nil || strings.TrimSpace(string(tasks)) != "1" {
		return bad
	}
	entries, e := os.ReadDir("/sys/fs/cgroup")
	if e != nil {
		return e
	}
	for _, f := range entries {
		if f.IsDir() {
			return bad
		}
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(g.root.Fd()), &st) != nil || unix.Fstatfs(int(g.root.Fd()), &fs) != nil ||
		fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Ino <= 1 || (g.group != 0 && st.Ino != g.group) {
		return bad
	}
	g.group = st.Ino
	return nil
}
func specForLeaf() (*ebpf.CollectionSpec, error) {
	spec, e := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(elf))
	if e != nil {
		return nil, e
	}
	d, c := spec.Maps["trg31_lease"], spec.Maps["trg31_counts"]
	if len(spec.Maps) != 2 || len(spec.Programs) != 2 || d == nil || c == nil || d.Type != ebpf.Hash || d.KeySize != 4 || d.ValueSize != 464 || d.MaxEntries != 1 || d.Flags != 128 ||
		c.Type != ebpf.Array || c.ValueSize != 40 || c.KeySize != 4 || c.MaxEntries != 2 || c.Flags != 8 || binary.Size(lease{}) != 464 {
		return nil, bad
	}
	return spec, nil
}
func (g *guard) load() error {
	if role != "target" || os.Getpid() != 1 || os.Geteuid() != 0 || object != env("QUALIFIED_ELF") {
		return bad
	}
	var e error
	g.root, e = os.Open("/sys/fs/cgroup")
	if e != nil {
		return e
	}
	if e = g.check(); e != nil {
		return e
	}
	spec, e := specForLeaf()
	if e != nil {
		return e
	}
	g.obj, e = ebpf.NewCollection(spec)
	if e != nil {
		return e
	}
	for i, n := range []string{"trg31_ingress", "trg31_egress"} {
		h := []ebpf.AttachType{ebpf.AttachCGroupInetIngress, ebpf.AttachCGroupInetEgress}[i]
		p := g.obj.Programs[n]
		if p == nil || p.Type() != ebpf.CGroupSKB || spec.Programs[n].AttachType != h {
			return bad
		}
	}
	return nil
}
func (g *guard) attach() error {
	if g.check() != nil || len(g.links) != 0 {
		return bad
	}
	for i, n := range []string{"trg31_ingress", "trg31_egress"} {
		h := []ebpf.AttachType{ebpf.AttachCGroupInetIngress, ebpf.AttachCGroupInetEgress}[i]
		l, e := attachTyped(link.RawLinkOptions{Target: int(g.root.Fd()), Program: g.obj.Programs[n], Attach: h})
		if e != nil {
			return e
		}
		g.links = append(g.links, l)
	}
	return g.attached()
}
func (g *guard) attached() error {
	if len(g.links) != 2 || g.check() != nil {
		return bad
	}
	for i, l := range g.links {
		h := []ebpf.AttachType{ebpf.AttachCGroupInetIngress, ebpf.AttachCGroupInetEgress}[i]
		info, e := l.Info()
		if e != nil || info.Cgroup() == nil || info.Cgroup().CgroupId != g.group || ebpf.AttachType(info.Cgroup().AttachType) != h {
			return bad
		}
	}
	return nil
}
func (g *guard) snapshot() ([2]counts, error) {
	var c [2]counts
	for i := range c {
		if g.obj.Maps["trg31_counts"].Lookup(uint32(i), &c[i]) != nil {
			return c, bad
		}
	}
	return c, nil
}
func (g *guard) apply(pub ed25519.PublicKey, cmd command, i int, nonce string, start int64) error {
	if g.last != uint64(i) || g.check() != nil {
		return bad
	}
	received := mono()
	if !verify(pub, cmd, i, g.group, nonce) {
		return bad
	}
	accepted := mono()
	// In this unique calibration only, the socket owner and attachment are
	// the same leaf. The 3.1 ELF is qualified for this ABI, 3.2 Pod pins are not.
	now := uint64(time.Now().UnixNano())
	l := lease{Version: 31, Parent: g.group, Child: g.group, Generation: uint64(i + 1), Issued: now, Expires: now + uint64(12*time.Second), Deadline: uint64(nano(unix.CLOCK_BOOTTIME)) + uint64(12*time.Second), Requested: uint64(received), Received: uint64(accepted)}
	copy(l.Boot[:], boot)
	copy(l.Pod[:], pod)
	l.Proof = sha256.Sum256([]byte(cmd.Message))
	l.Scope = sha256.Sum256([]byte(run))
	b, e := hex.DecodeString(strings.TrimPrefix(env("IMAGE_DIGEST"), "sha256:"))
	if e != nil || len(b) != 32 {
		return bad
	}
	copy(l.Image[:], b)
	if states[i] == "TRUSTED" {
		l.Grant = 1
	}
	flag := ebpf.UpdateExist
	if i == 0 {
		flag = ebpf.UpdateNoExist
	}
	before, e := g.snapshot()
	if e != nil {
		return e
	}
	l.ActiveLo = uint64(mono())
	m := g.obj.Maps["trg31_lease"]
	if e = m.Update(uint32(0), &l, flag); e != nil {
		return e
	}
	if i == 0 {
		if e = g.attach(); e != nil {
			return e
		}
	}
	var got lease
	if m.Lookup(uint32(0), &got) != nil || got != l || g.attached() != nil {
		return bad
	}
	hi := mono()
	after, e := g.snapshot()
	if e != nil {
		return e
	}
	g.last++
	log("apply", data{"generation": g.last, "state": states[i], "command": cmd, "evaluation_ns": received, "accepted_ns": accepted,
		"active_lo_ns": l.ActiveLo, "active_hi_ns": hi, "scheduled_ns": start + offsets[i]*int64(time.Millisecond), "deadline_boot_ns": l.Deadline, "before": before, "after": after})
	return nil
}

// An application ticket proves the issuer, the exact leaf command, the flow
// and the scheduled request number. Tickets for generation 2 exercise denial;
// they never grant an operation to a targeted peer.
var flows = []string{"in_new", "in_keep", "out_new", "out_keep", "control_new", "control_keep"}

type tickets map[string][]string

func epoch(seq int) int {
	if seq < 13 {
		return 1
	}
	if seq < 28 {
		return 2
	}
	return 3
}
func ticketMessage(cmd command, flow string, seq int) string {
	return fmt.Sprintf("trg32-op/v1|%s|%s|%d", digest([]byte(cmd.Message)), flow, seq)
}
func ticketValid(pub ed25519.PublicKey, cmd command, flow string, seq int, s string) bool {
	raw, e := base64.StdEncoding.Strict().DecodeString(s)
	return e == nil && len(pub) == 32 && len(raw) == 64 && base64.StdEncoding.EncodeToString(raw) == s && ed25519.Verify(pub, []byte(ticketMessage(cmd, flow, seq)), raw)
}
func (a tickets) validate(pub ed25519.PublicKey, cmds []command) bool {
	if len(a) != len(flows) || len(cmds) != 3 {
		return false
	}
	for _, f := range flows {
		if len(a[f]) != count {
			return false
		}
		for n, s := range a[f] {
			if !ticketValid(pub, cmds[epoch(n)-1], f, n, s) {
				return false
			}
		}
	}
	return true
}

type briefing struct {
	Target   string
	Group    uint64
	Nonce    string
	Commands []command
	Start    int64
}

func commandText(i int, group uint64, nonce, targetID, witnessID string) string {
	return fmt.Sprintf("trg32-leaf/v2|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s|%d|%s|%d", run, ns, env("NS_UID"), env("NODE_UID"), boot, targetID, witnessID, env("IMAGE_DIGEST"), object, group, nonce, i+1, states[i], offsets[i])
}
func (b briefing) valid(pub ed25519.PublicKey, witness string) bool {
	if !uidRE.MatchString(b.Target) || b.Target == witness || b.Group <= 1 || len(b.Commands) != 3 || len(pub) != 32 || len(b.Nonce) != 64 {
		return false
	}
	for i, m := range b.Commands {
		sig, e := base64.StdEncoding.Strict().DecodeString(m.Signature)
		if e != nil || m.Message != commandText(i, b.Group, b.Nonce, b.Target, witness) || !ed25519.Verify(pub, []byte(m.Message), sig) {
			return false
		}
	}
	return true
}
func brief(b briefing) error {
	c, e := dial(localIP("WITNESS_IP"), ctrlPort, time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if e = json.NewEncoder(c).Encode(b); e != nil {
		return e
	}
	s, e := bufio.NewReader(c).ReadString('\n')
	if e != nil || s != run+" ready\n" || mono() >= b.Start {
		return bad
	}
	return nil
}

// The leaf closes its ingress application sessions. For the reverse direction
// the independent witness implements its own scheduled receiver fence. We
// distinguish these application effects from the two BPF links.
type keeper struct {
	c    net.Conn
	id   uint64
	port int
}
type echo struct {
	listener   net.Listener
	done       chan struct{}
	once       sync.Once
	n          atomic.Uint64
	mu         sync.Mutex
	current    int
	cmds       []command
	pub        ed25519.PublicKey
	seen       map[string]bool
	peers      map[string]keeper
	operations int
}

func (x *echo) arm(b briefing, pub ed25519.PublicKey) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.current = 1
	x.cmds = b.Commands
	x.pub = pub
	x.seen = map[string]bool{}
	x.peers = map[string]keeper{}
	log("epoch", data{"generation": 1, "start_ns": b.Start, "commands": b.Commands, "public": base64.StdEncoding.EncodeToString(pub)})
}
func abort(c net.Conn) bool {
	tcp, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	e := tcp.SetLinger(0)
	return tcp.Close() == nil && e == nil
}
func (x *echo) advance(gen int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if gen != x.current+1 {
		panic(bad)
	}
	x.current = gen
	log("epoch", data{"generation": gen})
	if gen == 2 {
		for flow, peer := range x.peers {
			begin := mono()
			ok := abort(peer.c)
			log("invalidate", data{"flow": flow, "conn": peer.id, "port": peer.port, "generation": 1, "begin_ns": begin, "closed": ok})
			delete(x.peers, flow)
		}
	}
}
func (x *echo) authorize(flow string, n, g, session int, ticket string) string {
	if g < 1 || g > 3 || n < 0 || n >= count || g != epoch(n) || len(x.cmds) != 3 ||
		!ticketValid(x.pub, x.cmds[g-1], flow, n, ticket) {
		return "signature"
	}
	if !strings.HasPrefix(flow, "control_") {
		if g != x.current {
			return "generation"
		}
		if g == 2 {
			return "revoked"
		}
		if session != x.current {
			return "socket"
		}
	}
	key := fmt.Sprintf("%s:%d", flow, n)
	if x.seen[key] {
		return "duplicate"
	}
	x.seen[key] = true
	x.operations++ // the sole benign operation, a counter increment
	return "accepted"
}
func listen() (*echo, error) {
	l, e := net.Listen("tcp4", net.JoinHostPort(localIP("POD_IP"), appPort))
	if e != nil {
		return nil, e
	}
	x := &echo{listener: l, done: make(chan struct{})}
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			id := x.n.Add(1)
			if id > 160 {
				c.Close()
				continue
			}
			x.mu.Lock()
			session := x.current
			x.mu.Unlock()
			go x.handle(c, id, session)
		}
	}()
	return x, nil
}
func (x *echo) handle(c net.Conn, id uint64, session int) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	scan := bufio.NewScanner(io.LimitReader(c, 16384))
	scan.Buffer(make([]byte, 256), 256)
	port := c.RemoteAddr().(*net.TCPAddr).Port
	for scan.Scan() {
		recv := mono()
		line := scan.Text()
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == run && f[1] == "done" && role == "witness" {
			fmt.Fprintln(c, line)
			x.once.Do(func() { close(x.done) })
			return
		}
		if len(f) != 6 || f[0] != run {
			return
		}
		flow := f[1]
		allowed := map[string]bool{"in_new": true, "in_keep": true}
		if role == "witness" {
			allowed = map[string]bool{"out_new": true, "out_keep": true, "control_new": true, "control_keep": true}
		}
		if !allowed[flow] || (f[5] != "probe" && f[5] != "replay") {
			return
		}
		seq, e := strconv.Atoi(f[2])
		if e != nil || seq < 0 || seq >= count {
			return
		}
		gen, e := strconv.Atoi(f[3])
		if e != nil {
			return
		}
		x.mu.Lock()
		result := x.authorize(flow, seq, gen, session, f[4])
		applied := mono()
		op := x.operations
		active := x.current
		if result == "accepted" && seq == 0 && gen == 1 && (flow == "in_keep" || flow == "out_keep") {
			x.peers[flow] = keeper{c, id, port}
		}
		x.mu.Unlock()
		_, e = fmt.Fprintln(c, line, pod, result)
		kind := "rx"
		if f[5] == "replay" {
			kind = "replay_rx"
		}
		log(kind, data{"flow": flow, "seq": seq, "received_ns": recv, "decision_ns": applied, "reply_ns": mono(), "write_ok": e == nil,
			"conn": id, "port": port, "session": session, "generation": gen, "active": active, "ticket_sha256": digest([]byte(f[4])),
			"result": result, "executed": result == "accepted", "counter": op})
		if e != nil {
			return
		}
	}
}
func (x *echo) finish() {
	x.mu.Lock()
	defer x.mu.Unlock()
	log("operations", data{"counter": x.operations})
}

func dial(ip string, port string, d time.Duration) (net.Conn, error) {
	if ip == "" || d <= 0 {
		return nil, bad
	}
	return net.DialTimeout("tcp4", net.JoinHostPort(ip, port), d)
}

type stream struct {
	c      net.Conn
	rd     *bufio.Reader
	port   int
	opened int64
}

func connect(ip string, d time.Duration) (*stream, error) {
	c, e := dial(ip, appPort, d)
	if e != nil {
		return nil, e
	}
	return &stream{c, bufio.NewReaderSize(c, 512), c.LocalAddr().(*net.TCPAddr).Port, mono()}, nil
}
func status(e error) string {
	var ne net.Error
	if errors.As(e, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(e, unix.EPERM) || errors.Is(e, unix.EACCES) {
		return "denied"
	}
	if errors.Is(e, io.EOF) || errors.Is(e, unix.ECONNRESET) || errors.Is(e, unix.EPIPE) {
		return "closed"
	}
	return "error"
}
func attempt(flow, ip, server string, seq int, scheduled int64, hold **stream, ticket string, replay bool) {
	wait(scheduled)
	start := mono()
	limit := scheduled + timeout
	gen := epoch(seq)
	kind, tag := "probe", "probe"
	if replay {
		kind, tag = "replay_tx", "replay"
	}
	v := data{"flow": flow, "seq": seq, "scheduled_ns": scheduled, "start_ns": start, "server": server, "write_ok": false, "status": "gap", "generation": gen, "ticket_sha256": digest([]byte(ticket))}
	defer func() { v["end_ns"] = mono(); log(kind, v) }()
	if start >= limit {
		return
	}
	var conn *stream
	if hold != nil {
		conn = *hold
		if conn == nil && seq != 28 {
			return
		}
	}
	if conn == nil {
		var e error
		conn, e = connect(ip, time.Duration(limit-start))
		if e != nil {
			v["status"] = status(e)
			v["stage"] = "connect"
			return
		}
		if hold != nil {
			*hold = conn
		} else {
			defer conn.c.Close()
		}
	}
	v["port"], v["opened_ns"] = conn.port, conn.opened
	if conn.c.SetDeadline(time.Now().Add(time.Duration(limit-mono()))) != nil {
		v["status"] = "error"
		return
	}
	msg := fmt.Sprintf("%s %s %d %d %s %s", run, flow, seq, gen, ticket, tag)
	v["write_ns"] = mono()
	if _, e := fmt.Fprintln(conn.c, msg); e != nil {
		v["status"] = status(e)
		v["stage"] = "write"
		return
	}
	v["write_ok"] = true
	for {
		reply, e := conn.rd.ReadSlice('\n')
		if e != nil {
			v["status"] = status(e)
			v["stage"] = "read"
			if len(reply) != 0 {
				v["status"] = "partial"
			}
			return
		}
		now := mono()
		parts := strings.Fields(string(reply))
		if len(parts) != 8 || parts[0] != run || parts[1] != flow || parts[6] != server || parts[5] != tag {
			v["status"] = "wrong"
			return
		}
		if string(reply) == msg+" "+server+" "+parts[7]+"\n" {
			v["status"] = "rejected"
			if parts[7] == "accepted" {
				v["status"] = "ok"
			}
			v["reply_ns"] = now
			v["result"] = parts[7]
			return
		}
		old, e := strconv.Atoi(parts[2])
		if e != nil || old < 0 || old >= seq || hold == nil {
			v["status"] = "wrong"
			return
		}
		log("late", data{"flow": flow, "seq": old, "reply_ns": now, "port": conn.port, "result": parts[7], "ticket_sha256": digest([]byte(parts[4]))})
	}
}

func generate(wg *sync.WaitGroup, base, ip, id string, t int64, ts tickets) error {
	conn, e := connect(ip, 500*time.Millisecond)
	if e != nil {
		return e
	}
	for _, suffix := range []string{"new", "keep"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			flow := base + "_" + suffix
			var hold **stream
			if suffix == "keep" {
				hold = &conn
				defer func() {
					if conn != nil {
						conn.c.Close()
					}
				}()
			}
			for i := 0; i < count; i++ {
				if i == 28 && hold != nil && base != "control" {
					// Discard the old sender descriptor, never re-use it under a fresh grant.
					begin := mono()
					ok := conn.c.Close() == nil
					log("retire", data{"flow": flow, "opened_ns": conn.opened, "port": conn.port, "closed": ok, "begin_ns": begin})
					conn = nil
				}
				attempt(flow, ip, id, i, t+period*int64(i), hold, ts[flow][i], false)
			}
		}()
	}
	if base != "control" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			flow := base + "_keep"
			// A separate fresh connection, same signed seq=0, generation 1.
			attempt(flow, ip, id, 0, t+6500*int64(time.Millisecond), nil, ts[flow][0], true)
		}()
	}
	return nil
}
func target() error {
	var g guard
	defer g.close()
	if e := g.load(); e != nil {
		return e
	}
	pub, e := base64.StdEncoding.Strict().DecodeString(env("PUBLIC_KEY"))
	if e != nil || len(pub) != 32 {
		return bad
	}
	nonceBuf := make([]byte, 32)
	if _, e = rand.Read(nonceBuf); e != nil {
		return e
	}
	nonce := hex.EncodeToString(nonceBuf)
	x, e := listen()
	if e != nil {
		return e
	}
	defer x.listener.Close()
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(localIP("POD_IP")), Port: 18182})
	if e != nil {
		return e
	}
	defer l.Close()
	log("ready", data{"cgroup": g.group, "nonce": nonce, "public": env("PUBLIC_KEY")})
	l.SetDeadline(time.Now().Add(65 * time.Second))
	c, e := l.Accept()
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	var batch struct {
		Commands []command
		Tickets  tickets
	}
	dec := json.NewDecoder(io.LimitReader(c, 49152))
	dec.DisallowUnknownFields()
	if dec.Decode(&batch) != nil || !batch.Tickets.validate(pub, batch.Commands) {
		return bad
	}
	cmds := batch.Commands
	for i, cmd := range cmds {
		if !verify(pub, cmd, i, g.group, nonce) {
			return bad
		}
	}
	precommit := mono()
	log("precommit", data{"accepted_ns": precommit, "commands": cmds})
	if e = g.apply(pub, cmds[0], 0, nonce, precommit); e != nil {
		return e
	}
	start := mono() + int64(1200*time.Millisecond)
	b := briefing{pod, g.group, nonce, cmds, start}
	x.arm(b, pub)
	if e = brief(b); e != nil {
		return e
	}
	log("start", data{"start_ns": start})
	if _, e = fmt.Fprintln(c, run, start, pod); e != nil {
		return e
	}
	c.Close()
	l.Close()
	var wg sync.WaitGroup
	if e = generate(&wg, "out", localIP("WITNESS_IP"), env("WITNESS_UID"), start, batch.Tickets); e != nil {
		return e
	}
	for _, i := range []int{1, 2} {
		wait(start + offsets[i]*int64(time.Millisecond))
		if e = g.apply(pub, cmds[i], i, nonce, start); e != nil {
			return e
		}
		x.advance(i + 1)
	}
	wg.Wait()
	wait(start + int64(8350*time.Millisecond))
	stats, e := g.snapshot()
	if e != nil || g.attached() != nil {
		return bad
	}
	x.finish()
	log("final", data{"counters": stats, "cgroup": g.group})
	return nil
}
func witness() error {
	x, e := listen()
	if e != nil {
		return e
	}
	defer x.listener.Close()
	pub, e := base64.StdEncoding.Strict().DecodeString(env("PUBLIC_KEY"))
	if e != nil || len(pub) != 32 {
		return bad
	}
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(localIP("POD_IP")), Port: 18182})
	if e != nil {
		return e
	}
	defer l.Close()
	log("ready", data{})
	l.SetDeadline(time.Now().Add(100 * time.Second))
	c, e := l.Accept()
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	var b briefing
	dec := json.NewDecoder(io.LimitReader(c, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&b) != nil || !b.valid(pub, pod) || b.Start <= mono() || b.Start > mono()+int64(2*time.Second) {
		return bad
	}
	x.arm(b, pub)
	if _, e = fmt.Fprintln(c, run, "ready"); e != nil {
		return e
	}
	c.Close()
	l.Close()
	// Retire the old server after withdrawal, between two scheduled samples.
	wait(b.Start + 2550*int64(time.Millisecond))
	x.advance(2)
	wait(b.Start + 5500*int64(time.Millisecond))
	x.advance(3)
	select {
	case <-x.done:
		time.Sleep(500 * time.Millisecond)
		x.finish()
		return nil
	case <-time.After(15 * time.Second):
		return bad
	}
}
func client() error {
	req := env("REQUESTS")
	if len(req) > 8192 || !json.Valid([]byte(req)) {
		return bad
	}
	c, e := dial(localIP("TARGET_IP"), ctrlPort, time.Second)
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	var cmds []command
	var ts tickets
	if json.Unmarshal([]byte(req), &cmds) != nil || json.Unmarshal([]byte(env("TICKETS")), &ts) != nil || len(cmds) != 3 || len(ts) != len(flows) {
		return bad
	}
	for _, f := range flows {
		if len(ts[f]) != count {
			return bad
		}
	}
	if e = json.NewEncoder(c).Encode(data{"Commands": cmds, "Tickets": ts}); e != nil {
		return e
	}
	var id, uid string
	var start int64
	if _, e = fmt.Fscanln(bufio.NewReader(c), &id, &start, &uid); e != nil || id != run || uid != env("TARGET_UID") || start <= mono() || start > mono()+int64(2*time.Second) {
		return bad
	}
	log("start", data{"start_ns": start})
	var wg sync.WaitGroup
	if e = generate(&wg, "in", localIP("TARGET_IP"), uid, start, ts); e != nil {
		return e
	}
	if e = generate(&wg, "control", localIP("WITNESS_IP"), env("WITNESS_UID"), start, ts); e != nil {
		return e
	}
	wg.Wait()
	wait(start + int64(8500*time.Millisecond))
	end, e := dial(localIP("WITNESS_IP"), appPort, time.Second)
	if e != nil {
		return e
	}
	defer end.Close()
	end.SetDeadline(time.Now().Add(time.Second))
	if _, e = fmt.Fprintln(end, run, "done"); e != nil {
		return e
	}
	line, e := bufio.NewReader(end).ReadString('\n')
	if e != nil || line != run+" done\n" {
		return bad
	}
	return nil
}
func experiment() error {
	if e := setup(); e != nil {
		return e
	}
	switch role {
	case "target":
		return target()
	case "client":
		return client()
	case "witness":
		return witness()
	}
	return bad
}
func main() {
	if e := experiment(); e != nil {
		log("stop", data{"complete": false, "cause": e.Error()})
		os.Exit(1)
	}
	log("stop", data{"complete": true})
}

// RawLink.Info only returns the generic fields in cilium/ebpf v0.22.0.
// Read the type-specific metadata through the very same kernel link, without
// a lookup by ID or a fallback to a different attachment mechanism.
func attachTyped(options link.RawLinkOptions) (link.Link, error) {
	raw, err := link.AttachRawLink(options)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	original, err := raw.Info()
	if err != nil {
		return nil, err
	}
	fd, err := unix.FcntlInt(uintptr(raw.FD()), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	typed, err := link.NewFromFD(fd) // takes ownership of the duplicate
	if err != nil {
		return nil, err
	}
	info, err := typed.Info()
	if err != nil {
		typed.Close()
		return nil, err
	}
	if info.ID == 0 || info.Program == 0 || info.Type != link.CgroupType ||
		info.ID != original.ID || info.Program != original.Program ||
		info.Cgroup() == nil || ebpf.AttachType(info.Cgroup().AttachType) != options.Attach {
		typed.Close()
		return nil, unix.EINVAL
	}
	return typed, nil
}
