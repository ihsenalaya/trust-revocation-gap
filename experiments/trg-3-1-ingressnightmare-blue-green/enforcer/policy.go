//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const maxTTL = 12 * time.Second
const selector = "trg31.io/target"
const gateName = "trg31-gate"

var reject = errors.New("unverified local binding")
var dns = regexp.MustCompile("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
var uid = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
var imageRE = regexp.MustCompile("^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$")
var runtimeRE = regexp.MustCompile("^containerd://[a-f0-9]{64}$")

type config struct{ Namespace, Assessment, Workload, Image, Gate, Node, Boot, Bench, Mode string }

func nameOK(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, p := range strings.Split(s, ".") {
		if len(p) > 63 || !dns.MatchString(p) {
			return false
		}
	}
	return true
}

func environment() (config, error) {
	get := func(key string) string { return os.Getenv("TRG31_" + key) }
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	cfg := config{get("NAMESPACE"), get("ASSESSMENT"), get("WORKLOAD"), get("IMAGE"), get("GATE_IMAGE"), get("NODE"), strings.TrimSpace(string(b)), get("BENCH_IMAGE"), os.Getenv("TRG_BG_BACKEND")}
	if err != nil || !cfg.valid() {
		return config{}, reject
	}
	return cfg, nil
}

func (c config) valid() bool {
	return (c.Mode == "R" || c.Mode == "E") && c.Namespace == "trg31-bg" && c.Workload == "blue" && c.Assessment == "blue" && imageRE.MatchString(c.Bench) && c.Bench != c.Image && dns.MatchString(c.Namespace) && len(c.Namespace) <= 63 && c.Namespace != "default" && !strings.HasPrefix(c.Namespace, "kube-") &&
		nameOK(c.Assessment) && nameOK(c.Node) && nameOK(c.Workload) && len(c.Workload) <= 63 && imageRE.MatchString(c.Image) && imageRE.MatchString(c.Gate) && uid.MatchString(c.Boot)
}

func digest(ref string) [32]byte {
	_, v, _ := strings.Cut(ref, "@sha256:")
	buf, err := hex.DecodeString(v)
	if err != nil || len(buf) != 32 {
		return [32]byte{}
	}
	return [32]byte(buf)
}

func sameImage(actual, pin string) bool {
	if !imageRE.MatchString(pin) {
		return false
	}
	_, id, _ := strings.Cut(pin, "@")
	return actual == pin || actual == id || actual == "docker-pullable://"+pin
}

func id(s string) (v [40]byte) { copy(v[:], s); return }
func text(x [40]byte) string   { return strings.TrimRight(string(x[:]), "\x00") }
func hash(x any) [32]byte      { b, _ := json.Marshal(x); return sha256.Sum256(b) }
func now(k int32) uint64 {
	var ts unix.Timespec
	if unix.ClockGettime(k, &ts) != nil {
		panic("clock unavailable")
	}
	return uint64(ts.Nano())
}
func mono() uint64     { return now(unix.CLOCK_MONOTONIC) }
func bootTime() uint64 { return now(unix.CLOCK_BOOTTIME) }

type lease struct {
	Version, Parent, Child, Generation, Deadline, Issued, Expires, ActiveLo, Grant, Requested, Received, Pending uint64
	Scope, Runtime, Proof, Image                                                                                 [32]byte
	Boot, Pod, Assessment, Workload, Decision, Anchor                                                            [40]byte
	Withdrawn, Until, Blue, Proxy, Backend, PeersUntil                                                           uint64
	Peers                                                                                                        [32]byte
	ProxyUID, BackendUID                                                                                         [40]byte
}

type counters struct{ Drops, Pass, Syn, Payload, Other, Simulated, FirstNS, LastNS, Frozen uint64 }
type binding struct {
	Pod, Assessment, Workload, Runtime string
	Parent, Child                      uint64
}
type response struct {
	UID                 string
	Data                map[string]string
	Requested, Received uint64
	Anchor, Record      string
}
type moment struct{ Boot, UTC uint64 }

func sample() moment { return moment{bootTime(), uint64(time.Now().UnixNano())} }
func initial(c config, pod string, parent uint64) lease {
	return lease{Version: 3102, Parent: parent, Scope: hash(c), Image: digest(c.Image), Boot: id(c.Boot), Pod: id(pod)}
}
func (l lease) owns(c config, pod string, parent uint64) bool {
	return uid.MatchString(pod) && l.Version == 3102 && l.Parent == parent && parent != 0 && l.Scope == hash(c) && l.Pod == id(pod) && l.Boot == id(c.Boot) && l.Image == digest(c.Image)
}
func (l lease) deny() lease { l.Grant = 0; l.Pending = 0; return l }

func date(s string) (uint64, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.UnixNano() <= 0 || !strings.HasSuffix(s, "Z") || !time.Unix(0, t.UnixNano()).Equal(t) {
		return 0, reject
	}
	return uint64(t.UnixNano()), nil
}

// One way ratchet per Pod. Only a strictly newer authenticated decision
// may re-open a denied binding. Repeat observations never extend a lease.
func transition(c config, old lease, b binding, r response, at moment, trusted bool) (lease, error) {
	d := r.Data
	g, err := strconv.ParseUint(d["generation"], 10, 64)
	fail := old.deny()
	if err != nil || g == 0 || strconv.FormatUint(g, 10) != d["generation"] || g < old.Generation ||
		!old.owns(c, b.Pod, b.Parent) || !uid.MatchString(b.Assessment) || !uid.MatchString(b.Workload) ||
		!uid.MatchString(r.UID) || !uid.MatchString(r.Anchor) || r.Anchor == r.UID || r.Record == "" || d["assessmentUID"] != b.Assessment || d["workloadUID"] != b.Workload ||
		d["backend"] != c.Mode || old.Withdrawn != 0 || d["state"] != "TRUSTED" || d["isolation"] != "open" || d["withdrawnAt"] != "" || d["drainUntil"] != "" || d["image"] != c.Image || b.Child == 0 || b.Child == b.Parent || !runtimeRE.MatchString(b.Runtime) ||
		r.Requested == 0 || r.Received < r.Requested || at.Boot == 0 {
		return fail, reject
	}
	if old.Generation != 0 && (old.Anchor != id(r.Anchor) || old.Decision != id(r.UID) || old.Workload != id(b.Workload) || old.Assessment != id(b.Assessment)) {
		return fail, reject
	}
	start, e1 := date(d["decidedAt"])
	expires, e2 := date(d["expiresAt"])
	if e1 != nil || e2 != nil || expires <= start || expires-start > uint64(maxTTL) || start > at.UTC || at.UTC >= expires {
		return fail, reject
	}
	// Only operational may progress. Pin the exact anchor record and all other fields.
	body := maps.Clone(d)
	delete(body, "operational")
	proof := hash(struct {
		Record string
		Data   map[string]string
	}{r.Record, body})
	pending := d["state"] == "TRUSTED" && (d["operational"] == "pending" || (!trusted && d["operational"] == "applied"))
	allow := trusted && d["state"] == "TRUSTED" && d["operational"] == "applied"
	runtime := hash(b.Runtime)
	if old.Generation == g {
		if old.Proof != proof || old.Child != b.Child || old.Runtime != runtime || old.Deadline <= at.Boot {
			return fail, reject
		}
		if old.Pending == 1 && old.Grant == 0 && allow {
			old.Pending = 0
			old.Grant = 1
			old.Requested = r.Requested
			old.Received = r.Received
			return old, nil
		}
		if !allow && !(pending && old.Pending == 1 && old.Grant == 0) {
			return fail, nil
		}
		return old, nil
	}
	if start <= old.Issued || at.Boot > ^uint64(0)-(expires-at.UTC) {
		return fail, reject
	}
	l := old.deny()
	l.Assessment = id(b.Assessment)
	l.Workload = id(b.Workload)
	l.Decision = id(r.UID)
	l.Anchor = id(r.Anchor)
	if pending {
		l.Pending = 1
	}
	l.Child = b.Child
	l.Runtime = runtime
	l.Proof = proof
	l.Issued = start
	l.Expires = expires
	l.Generation = g
	l.Deadline = at.Boot + (expires - at.UTC)
	l.Requested = r.Requested
	l.Received = r.Received
	if allow {
		l.Grant = 1
	}
	return l, nil
}
