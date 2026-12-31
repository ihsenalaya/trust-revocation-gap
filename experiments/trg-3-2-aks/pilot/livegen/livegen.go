// SPDX-License-Identifier: Apache-2.0
// Standalone laboratory journal, with the original TRG 3.2 verifier.
// No production authority, host calls, K8s API, or persisted signing key.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	f "trg32/livegen/fence32"
)

const budget = 130000000
const margin = 5000000

var id = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
var name = regexp.MustCompile("^trg32-livegen-[au]-[0-9]{2}$")

type object map[string]any
type stamp struct{ Lo, UTC, Hi int64 }

func check(ok bool) {
	if !ok {
		panic("lab invariant")
	}
}
func good(err error) { check(err == nil) }
func mono() int64 {
	var t syscall.Timespec
	_, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&t)), 0)
	check(e == 0)
	return t.Nano()
}
func wall() stamp {
	s := stamp{mono(), time.Now().UnixNano(), mono()}
	check(s.Hi-s.Lo <= margin)
	return s
}
func (s stamp) t() time.Time { return time.Unix(0, s.UTC).UTC() }
func raw(a any) string       { b, e := json.Marshal(a); good(e); return string(b) }
func hash(a any) string      { return f.SHA(raw(a)) }
func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func decode(s string) []byte {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	good(e)
	check(encode(b) == s)
	return b
}
func sign(key ed25519.PrivateKey, kind string, a any) string {
	return encode(ed25519.Sign(key, []byte("livegen/1/"+kind+"\n"+raw(a))))
}
func verify(pub, kind string, a any, sig string) {
	p := decode(pub)
	check(len(p) == 32 && ed25519.Verify(p, []byte("livegen/1/"+kind+"\n"+raw(a)), decode(sig)))
}
func logrow(kind string, v any) { fmt.Println(raw(object{"kind": kind, "stamp": wall(), "data": v})) }
func ip(s string) bool {
	p := net.ParseIP(s)
	return p != nil && p.IsPrivate() && p.To4() != nil && p.String() == s
}

type actor struct{ Role, UID, IP, Key string }
type roster struct {
	Run, Image, Cluster, NS, Namespace, JournalNamespace, JournalNS, Node, Boot string
	Journal, Client, Target                                                     actor
	Source                                                                      string
}

func (r roster) valid() {
	check(name.MatchString(r.Run) && r.Namespace == "trg31-hc-"+r.Run[14:15] && r.JournalNamespace != r.Namespace &&
		(r.JournalNamespace == "trg31-hc-a" || r.JournalNamespace == "trg31-hc-u"))
	check(r.Target.Role == "target" && r.Client.Role == "client" && r.Journal.Role == "journal")
	check(regexp.MustCompile("^[a-z0-9]+[.]azurecr[.]io/trg/d32-livegen@sha256:[0-9a-f]{64}$").MatchString(r.Image))
	seen := map[string]bool{}
	for _, s := range []string{r.Cluster, r.NS, r.JournalNS, r.Node, r.Boot, r.Target.UID, r.Client.UID, r.Journal.UID} {
		check(id.MatchString(s) && !seen[s])
		seen[s] = true
	}
	check(len(decode(r.Source)) == 32)
	seen[r.Source] = true
	for _, a := range []actor{r.Target, r.Client, r.Journal} {
		check(ip(a.IP) && !seen[a.IP] && len(decode(a.Key)) == 32 && !seen[a.Key])
		seen[a.IP] = true
		seen[a.Key] = true
	}
}
func (r roster) cfg() f.Config {
	return f.Config{ClusterUID: r.Cluster, NamespaceUID: r.NS, Namespace: r.Namespace, Workload: r.Run + "-target", Image: r.Image, Backend: "C", JournalNamespace: r.JournalNamespace, JournalName: r.Run + "-journal", JournalUID: r.Journal.UID, PublicKeyB64: r.Journal.Key, SourceKeyB64: r.Source}
}

// Here the assessment ID is the run's source instance UID (journal Pod).
// The workload ID names a real Pod, not a Deployment. No ATA is created.
func (r roster) binding() f.Binding {
	return f.Binding{Backend: "C", AssessmentUID: r.Journal.UID, WorkloadUID: r.Target.UID, Image: r.Image, SpecHash: hash(r)}
}

type source struct {
	Identity   string
	Generation uint64
	State      string
	At         int64
}
type doc map[string]string
type event struct {
	Source   source
	Proof    string
	Decision doc
	At       stamp
}

var states = [4]string{"", "TRUSTED", "REVOKED", "TRUSTED"}

func issue(r roster, g uint64, key, src ed25519.PrivateKey) event {
	at := wall()
	s := source{hash(r), g, states[g], at.UTC}
	p := sign(src, "source", s)
	x := f.Record{Binding: r.binding(), Generation: g, Version: s.At, Issued: at.t(), Decided: wall().t(), Expires: at.t().Add(12 * time.Second), Digest: hash(s), KeyPin: hash(r.Source), State: s.State}
	if s.State == "REVOKED" {
		x.Action = "quarantine"
	}
	d, e := r.cfg().Seal(raw(x), key, wall().t())
	good(e)
	return event{s, p, d, wall()}
}

type journal struct {
	R       roster
	Records []event
}

func (j *journal) add(e event) {
	r := j.R
	g := uint64(len(j.Records) + 1)
	check(g <= 3)
	verify(r.Source, "source", e.Source, e.Proof)
	check(e.Source == (source{hash(r), g, states[g], e.Source.At}))
	now := wall().t()
	c := r.cfg()
	z, err := c.VerifyDecision(r.Journal.UID, e.Decision, e.Decision["record"], now)
	good(err)
	d, err := c.Open(r.Journal.UID, e.Decision, now)
	good(err)
	check(d.Binding == r.binding() && d.Digest == hash(e.Source) && z.Generation == g && z.State == states[g] && d.Version == e.Source.At && d.Issued.UnixNano() == d.Version && d.Expires.Equal(d.Issued.Add(12*time.Second)) && d.Expires.After(now.Add(margin)))
	if g > 1 {
		prev := j.Records[g-2]
		check(prev.At.Hi < e.At.Lo && prev.At.UTC < e.Source.At)
	}
	j.Records = append(j.Records, e)
}

// A decision's own authenticated anchor establishes its historical validity.
// Only comparison to the CURRENT authenticated head can grant access.
func (j *journal) classify(d doc, now time.Time) string {
	n := len(j.Records)
	check(n == 1 || n == 3)
	r := j.R
	c := r.cfg()
	head := j.Records[n-1].Decision
	current, err := c.Verify(r.Journal.UID, head, head["record"], now)
	good(err)
	x, err := c.Verify(r.Journal.UID, d, d["record"], now)
	good(err)
	check(current.Generation == uint64(n) && (x.Generation == 1 || x.Generation == current.Generation))
	check(raw(d) == raw(j.Records[x.Generation-1].Decision))
	if x.Generation < current.Generation {
		return "stale_generation"
	}
	check(current.RecordSHA256 == x.RecordSHA256)
	return "accepted"
}

type wire struct {
	tcp    *net.TCPConn
	reader *bufio.Reader
}

func wrap(c *net.TCPConn) *wire {
	good(c.SetDeadline(time.Now().Add(20 * time.Second)))
	good(c.SetNoDelay(true))
	return &wire{c, bufio.NewReaderSize(c, 32768)}
}
func listener(a actor, port int) *net.TCPListener {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(a.IP), Port: port})
	good(e)
	good(l.SetDeadline(time.Now().Add(145 * time.Second)))
	return l
}
func accept(l *net.TCPListener, a actor) *wire {
	c, e := l.AcceptTCP()
	good(e)
	check(c.RemoteAddr().(*net.TCPAddr).IP.String() == a.IP)
	good(l.Close())
	return wrap(c)
}
func dial(a, b actor, port int) *wire {
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(a.IP)}}
	c, e := d.Dial("tcp4", net.JoinHostPort(b.IP, strconv.Itoa(port)))
	good(e)
	return wrap(c.(*net.TCPConn))
}
func (c *wire) put(a any) {
	b := []byte(raw(a) + "\n")
	check(len(b) < 32768)
	n, e := c.tcp.Write(b)
	good(e)
	check(n == len(b))
}
func (c *wire) get(a any) {
	b, e := c.reader.ReadSlice('\n')
	good(e)
	good(json.Unmarshal(b, a))
	check(bytes.Equal(b, []byte(raw(a)+"\n")))
}

type socket struct {
	Cookie        uint64
	Local, Remote int
}

func (c *wire) snap() socket {
	var cookie uint64
	sz := uint32(8)
	ctrl, e := c.tcp.SyscallConn()
	good(e)
	good(ctrl.Control(func(fd uintptr) {
		_, _, err := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, 57, uintptr(unsafe.Pointer(&cookie)), uintptr(unsafe.Pointer(&sz)), 0)
		check(err == 0)
	}))
	check(sz == 8 && cookie > 0)
	return socket{cookie, c.tcp.LocalAddr().(*net.TCPAddr).Port, c.tcp.RemoteAddr().(*net.TCPAddr).Port}
}

type packet struct {
	Identity, Direction, Nonce string
	Round                      int
	At                         stamp
	Grants                     []doc
}
type signedPacket struct {
	Packet packet
	Proof  string
}
type receipt struct {
	Packet        string
	Read, Checked stamp
	Verdicts      []string
}
type answer struct {
	Receipt receipt
	Proof   string
}
type exchange struct {
	Wire    socket
	Request signedPacket
	Reply   answer
	Done    stamp
}

func direction(a actor) string {
	if a.Role == "client" {
		return "in"
	}
	return "out"
}
func (j *journal) grants() []doc {
	n := len(j.Records)
	check(n == 1 || n == 3)
	ds := []doc{j.Records[0].Decision}
	if n == 3 {
		ds = append(ds, j.Records[2].Decision)
	}
	return ds
}
func (j *journal) decide(q signedPacket, a actor, k ed25519.PrivateKey) answer {
	read := wall()
	p := q.Packet
	check(read.Lo >= p.At.Hi && read.Hi-p.At.Lo < budget)
	verify(a.Key, "tcp", p, q.Proof)
	check(p.Identity == hash(j.R) && p.Direction == direction(a) && len(decode(p.Nonce)) == 24 && p.Round == len(j.Records) && raw(p.Grants) == raw(j.grants()))
	results := []string{}
	for _, d := range p.Grants {
		results = append(results, j.classify(d, read.t()))
	}
	done := wall()
	check(done.Hi-p.At.Lo < budget)
	for _, d := range p.Grants {
		j.classify(d, done.t())
	}
	res := receipt{hash(q), read, done, results}
	return answer{res, sign(k, "reply", res)}
}
func (j *journal) send(c *wire, a, b actor, k ed25519.PrivateKey) exchange {
	socket := c.snap()
	nonce := make([]byte, 24)
	_, e := rand.Read(nonce)
	good(e)
	grants := j.grants()
	for _, d := range grants {
		j.classify(d, wall().t())
	}
	p := packet{hash(j.R), direction(a), encode(nonce), len(j.Records), wall(), grants}
	q := signedPacket{p, sign(k, "tcp", p)}
	c.put(q)
	var ans answer
	c.get(&ans)
	verify(b.Key, "reply", ans.Receipt, ans.Proof)
	check(ans.Receipt.Packet == hash(q))
	done := wall()
	check(done.Lo >= ans.Receipt.Checked.Hi && c.snap() == socket)
	return exchange{socket, q, ans, done}
}

type pair struct{ Sent, Received exchange }

func (j *journal) both(out, in *wire, a, b actor, k ed25519.PrivateKey) pair {
	var got exchange
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		socket := in.snap()
		var q signedPacket
		in.get(&q)
		reply := j.decide(q, b, k)
		in.put(reply)
		got = exchange{socket, q, reply, wall()}
		check(socket == in.snap())
	}()
	sent := j.send(out, a, b, k)
	wg.Wait()
	return pair{sent, got}
}
