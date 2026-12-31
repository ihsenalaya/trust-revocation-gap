package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestQualificationABI(t *testing.T) {
	if _, e := specForLeaf(); e != nil {
		t.Fatal(e)
	}
}
func TestCalibrationAuthority(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	run = "trg32-gen-a-01"
	pod = "target"
	object = digest(elf)
	boot = "boot"
	ns = "trg31-hc-a"
	nonce := strings.Repeat("a", 64)
	for i := range offsets {
		m := message(i, 12, nonce)
		c := command{m, base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(m)))}
		if !verify(pub, c, i, 12, nonce) {
			t.Fatal("valid authorization")
		}
		if verify(pub, c, (i+1)%3, 12, nonce) || verify(pub, c, i, 19, nonce) || verify(pub, c, i, 12, strings.Repeat("b", 64)) {
			t.Fatal("replay")
		}
		c.Message += "!"
		if verify(pub, c, i, 12, nonce) {
			t.Fatal("corrupt")
		}
	}
}
func TestScope(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "169.254.169.254", "::1", "service.invalid", "203.0.113.1"} {
		t.Setenv("WITNESS_IP", s)
		if localIP("WITNESS_IP") != "" {
			t.Fatal("unsafe peer")
		}
	}
}

func TestGenerationFence(t *testing.T) {
	pub, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	x := echo{current: 1, cmds: []command{{Message: "one"}, {Message: "two"}, {Message: "three"}}, pub: pub, seen: map[string]bool{}}
	all := tickets{}
	for _, f := range flows {
		for n := 0; n < count; n++ {
			all[f] = append(all[f], base64.StdEncoding.EncodeToString(ed25519.Sign(k, []byte(ticketMessage(x.cmds[epoch(n)-1], f, n)))))
		}
	}
	if !all.validate(pub, x.cmds) {
		t.Fatal("valid tickets")
	}
	probe := func(f string, n, session int, want string) {
		t.Helper()
		got := x.authorize(f, n, epoch(n), session, all[f][n])
		if got != want {
			t.Fatalf("%v vs %v", got, want)
		}
	}
	for _, f := range []string{"in_keep", "out_keep"} {
		x.current = 1
		probe(f, 0, 1, "accepted")
		probe(f, 0, 1, "duplicate")
		x.current = 2
		probe(f, 1, 1, "generation")
		probe(f, 15, 2, "revoked")
		x.current = 3
		probe(f, 0, 3, "generation")
		probe(f, 15, 3, "generation")
		probe(f, 29, 1, "socket")
		probe(f, 29, 3, "accepted")
	}
	if x.operations != 4 {
		t.Fatal("operation escaped")
	}
	x.current = 2
	probe("control_keep", 19, 1, "accepted")
	all["in_keep"][0] = all["out_keep"][0]
	if all.validate(pub, x.cmds) || x.authorize("in_keep", 0, 1, 1, all["in_keep"][0]) != "signature" {
		t.Fatal("tampered flow")
	}
}
func TestSchedule(t *testing.T) {
	for i := 0; i < count; i++ {
		want := 1
		if int64(i)*period > 2500000000 {
			want = 2
		}
		if int64(i)*period > 5500000000 {
			want = 3
		}
		if epoch(i) != want {
			t.Fatal("cadence")
		}
	}
}
