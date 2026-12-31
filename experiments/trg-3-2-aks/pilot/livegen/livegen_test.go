// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"
)

func rejects(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("expected refusal")
		}
	}()
	fn()
}
func fixture(g int) (journal, ed25519.PrivateKey, ed25519.PrivateKey) {
	actorFor := func(s string, n int) (actor, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(rand.Reader)
		good(e)
		return actor{s, fmt.Sprintf("00000000-0000-0000-0000-%012d", n), fmt.Sprintf("10.50.0.%d", n), encode(p)}, k
	}
	a, ka := actorFor("client", 1)
	b, kb := actorFor("target", 2)
	u, ku := actorFor("journal", 3)
	s, ks := actorFor("source", 4)
	uid := func(n int) string { x, _ := actorFor("example", n); return x.UID }
	r := roster{"trg32-livegen-u-01", "lab.azurecr.io/trg/d32-livegen@sha256:" + strings.Repeat("a", 64), uid(5), uid(6), "trg31-hc-u", "trg31-hc-a", uid(7), uid(8), uid(9), u, a, b, s.Key}
	r.valid()
	j := journal{R: r}
	for n := 1; n <= g; n++ {
		j.add(issue(r, uint64(n), ku, ks))
	}
	return j, ka, kb
}
func TestFreshOnly(t *testing.T) {
	j, _, _ := fixture(3)
	if j.classify(j.Records[0].Decision, wall().t()) != "stale_generation" || j.classify(j.Records[2].Decision, wall().t()) != "accepted" {
		t.Fatal("floor")
	}
	j.Records = j.Records[:2]
	rejects(t, func() { j.classify(j.Records[0].Decision, wall().t()) })
	j.Records = j.Records[:1]
	if j.classify(j.Records[0].Decision, wall().t()) != "accepted" {
		t.Fatal("initial")
	}
	rejects(t, func() {
		j.classify(j.Records[0].Decision, time.Unix(0, j.Records[0].Source.At).Add(12*time.Second-5*time.Millisecond))
	})
}
func TestBrokenHistory(t *testing.T) {
	j, _, _ := fixture(3)
	x := j.Records[2]
	j.Records = j.Records[:1]
	rejects(t, func() { j.add(x) })
	rejects(t, func() { j.add(j.Records[0]) })
	rejects(t, func() { j.R.Target.UID = j.R.Client.UID; j.R.valid() })
}
func TestGrants(t *testing.T) {
	j, _, _ := fixture(3)
	bad, _, _ := fixture(3)
	rejects(t, func() { j.classify(bad.Records[0].Decision, wall().t()) })
	x := j.Records[0].Decision
	rejects(t, func() { j.classify(x, time.Unix(0, j.Records[0].Source.At).Add(12*time.Second)) })
	x["signature"] = j.Records[2].Decision["signature"]
	rejects(t, func() { j.classify(x, wall().t()) })
}
func TestBoundPair(t *testing.T) {
	j, a, b := fixture(3)
	p := packet{hash(j.R), "in", encode(make([]byte, 24)), 3, wall(), j.grants()}
	makeQ := func() signedPacket { return signedPacket{p, sign(a, "tcp", p)} }
	q := makeQ()
	x := j.decide(q, j.R.Client, b)
	verify(j.R.Target.Key, "reply", x.Receipt, x.Proof)
	if x.Receipt.Packet != hash(q) || raw(x.Receipt.Verdicts) != "[\"stale_generation\",\"accepted\"]" {
		t.Fatal("pair")
	}
	rejects(t, func() { j.decide(q, j.R.Target, a) })
	p.At.Lo -= budget
	rejects(t, func() { j.decide(makeQ(), j.R.Client, b) })
	p.At = wall()
	p.Grants[0] = p.Grants[1]
	rejects(t, func() { j.decide(makeQ(), j.R.Client, b) })
}
