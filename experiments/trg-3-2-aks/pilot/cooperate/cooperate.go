// SPDX-License-Identifier: Apache-2.0
// An application readiness check for a persistent write. This is not a
// classifier for dropped packets. Each challenge expires with its own slot.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"trg31/agent/fence32"
)

type permit3 struct {
	Run, Flow, Server     string
	Seq                   int
	Sent, Deadline, Check int64
	Epoch                 uint64
	Record                string
}
type message3 struct {
	Signed permit3
	Proof  string
	Lease  *envelope
}
type check3 struct {
	ok      bool
	epoch   uint64
	expires int64
	hash    string
	at      int64
}

var pending3 [count]chan check3
var key3 ed25519.PrivateKey
var peer3 ed25519.PublicKey
var grant3 envelope // under epochLock
var cfg3 fence32.Config
var floor3 uint64 // only accessed by the single in_new loop

func enc3(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func init3() error {
	for i := range pending3 {
		pending3[i] = make(chan check3, 1)
	}
	if role == "witness" || role == "target" {
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return bad
		}
		key3 = k
		log("receiver_key", data{"public": enc3(pub)})
	}
	if role == "witness" {
		return nil
	}
	k := "WITNESS_KEY"
	if role == "client" {
		k = "TARGET_KEY"
	}
	pub, e := base64.StdEncoding.Strict().DecodeString(env(k))
	if e != nil || len(pub) != ed25519.PublicKeySize || enc3(pub) != env(k) {
		return bad
	}
	peer3 = pub
	c, e := fence32.FromEnv(ns, env("TRG31_WORKLOAD"), env("TRG31_IMAGE"), "C")
	if e != nil || c.NamespaceUID != env("NS_UID") || !strings.HasSuffix(c.Image, "@"+env("IMAGE_DIGEST")) {
		return bad
	}
	cfg3 = c
	return nil
}
func payload3(p permit3) []byte {
	b, _ := json.Marshal(p)
	return append([]byte("TRG32/app-ready/v3\n"), b...)
}
func proof3(pub ed25519.PublicKey, p permit3, s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	return e == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, payload3(p), b)
}

// Return no proof across an update or when the signed lease is no longer
// usable. This is checked independently by the other endpoint.
func reply3(c io.Writer, flow string, n int, sent, end, check int64, src, gen uint64, result string) error {
	body := fmt.Sprint(run, " ", flow, " ", n, " ", sent, " ", pod, " ", result)
	if (flow == "in_new" || flow == "out_new") && result == "accepted" {
		p := permit3{run, flow, pod, n, sent, end, check, src, ""}
		var lease *envelope
		if flow == "in_new" {
			epochLock.Lock()
			live := allowed.Load() && generation.Load() == gen && gen != 0 && uint64(nano(unix.CLOCK_BOOTTIME)) < leaseUntil
			x := grant3
			epochLock.Unlock()
			if !live {
				_, e := fmt.Fprintln(c, body, "-")
				return e
			}
			p.Epoch = gen
			p.Record = digest([]byte(x.Anchor))
			lease = &x
		}
		m := message3{p, enc3(ed25519.Sign(key3, payload3(p))), lease}
		b, e := json.Marshal(m)
		if e != nil {
			return bad
		}
		body += " " + enc3(b)
	}
	_, err := fmt.Fprintln(c, body)
	return err
}
func match3(p permit3, flow, id string, n int, sent, end, reply int64, epoch uint64) bool {
	return p.Run == run && p.Flow == flow && p.Server == id && p.Seq == n && p.Sent == sent && p.Deadline == end &&
		sent <= p.Check && p.Check < end && p.Check <= reply && p.Epoch > 0 &&
		((flow == "out_new" && p.Epoch == epoch && p.Record == "") || (flow == "in_new" && epoch == 0 && len(p.Record) == 64))
}
func response3(line []byte, v data, flow, id string, n int, sent, end, rx int64, epoch uint64) (check3, error) {
	var zero check3
	fields := strings.Fields(string(line))
	if len(fields) != 7 {
		return zero, bad
	}
	if fields[6] == "-" && flow == "in_new" {
		v["permit_unavailable"] = true
		return zero, nil
	}
	b, e := base64.StdEncoding.Strict().DecodeString(fields[6])
	if e != nil {
		return zero, bad
	}
	var m message3
	if json.Unmarshal(b, &m) != nil {
		return zero, bad
	}
	canonical, e := json.Marshal(m)
	p := m.Signed
	if e != nil || string(canonical) != string(b) || !proof3(peer3, p, m.Proof) || !match3(p, flow, id, n, sent, end, rx, epoch) {
		return zero, bad
	}
	var expires int64
	if flow == "in_new" {
		x := m.Lease
		if x == nil || x.TargetUID != id || x.ContainerID != env("TARGET_CID") || x.AnchorUID != env("TARGET_ANCHOR") ||
			x.RV == "" || x.RV != x.Again || digest([]byte(x.Anchor)) != p.Record || p.Epoch < floor3 {
			return zero, bad
		}
		now := time.Now().UTC()
		z, e := cfg3.Verify(x.UID, x.Data, x.Anchor, now)
		r, err := cfg3.Open(x.UID, x.Data, now)
		if e != nil || err != nil || r.Binding.AssessmentUID != env("TRG32_ASSESSMENT_UID") ||
			r.Binding.WorkloadUID != env("TRG32_WORKLOAD_UID") || z.Generation != p.Epoch {
			return zero, bad
		}
		floor3 = z.Generation
		expires = z.Expires.UnixNano() - 5000000
	} else if m.Lease != nil {
		return zero, bad
	}
	h := digest(payload3(p))
	v["permit"], v["proof"], v["permit_hash"] = p, m.Proof, h
	at := mono()
	v["checked_ns"] = at
	return check3{true, p.Epoch, expires, h, at}, nil
}

func reason3(flow string, proof check3, at, utc, end int64, live bool, epoch uint64) string {
	if flow == "out_keep" && !live {
		return "target_not_authorized"
	}
	if !proof.ok {
		return "no_slot_permit"
	}
	if proof.at >= end || at >= end {
		return "slot_elapsed"
	}
	if flow == "in_keep" && utc >= proof.expires {
		return "lease_elapsed"
	}
	if flow == "out_keep" && proof.epoch != epoch {
		return "changed_epoch"
	}
	return ""
}
func gate3(flow string, n int, end int64, v data) (int64, uint64, uint64, bool) {
	if flow == "control_keep" {
		t, b, g := dispatchStamp()
		return t, b, g, true
	}
	var p check3
	timer := time.NewTimer(time.Duration(max(int64(0), end-mono())))
	select {
	case p = <-pending3[n]:
	case <-timer.C:
	}
	timer.Stop()
	epochLock.Lock()
	defer epochLock.Unlock()
	t := mono()
	b := uint64(nano(unix.CLOCK_BOOTTIME))
	utc := time.Now().UnixNano()
	live := allowed.Load() && t >= accepted.Load() && b < leaseUntil
	epoch := generation.Load()
	v["gate_boot_ns"], v["gate_utc_ns"], v["gate_epoch"] = b, utc, epoch
	v["gate_hash"], v["gate_generation"] = p.hash, p.epoch
	at := mono()
	v["gate_ns"] = at
	reason := reason3(flow, p, at, utc, end, live, epoch)
	if reason != "" {
		v["status"], v["stage"], v["local_reason"] = "local_refusal", "application", reason
		v["write_count"], v["attempted"] = 0, false
		return 0, 0, 0, false
	}
	v["attempted"] = true
	if flow == "in_keep" {
		return at, b, 0, true
	}
	return at, b, epoch, true
}
func decode3(line []byte, flow, id string, next int, read int64) (answer2, error) {
	var tag, f string
	var n int
	if _, e := fmt.Sscan(string(line), &tag, &f, &n); e != nil || n < next {
		return answer2{}, bad
	}
	return decode2(line, flow, id, n, read)
}
