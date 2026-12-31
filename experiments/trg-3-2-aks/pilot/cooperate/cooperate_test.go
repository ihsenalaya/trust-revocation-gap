package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestPermit3(t *testing.T) {
	pub, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p := permit3{run, "out_new", "node", 7, 1, 100, 20, 3, ""}
	sig := enc3(ed25519.Sign(k, payload3(p)))
	if !proof3(pub, p, sig) || !match3(p, "out_new", "node", 7, 1, 100, 21, 3) {
		t.Fatal("valid permit")
	}
	p.Seq++
	if proof3(pub, p, sig) || match3(p, "out_new", "node", 7, 1, 100, 21, 3) {
		t.Fatal("replay")
	}
}
func TestGate3(t *testing.T) {
	p := check3{true, 3, 200, "pin", 60}
	if reason3("in_keep", p, 70, 100, 90, false, 0) != "" || reason3("out_keep", p, 70, 100, 90, true, 3) != "" {
		t.Fatal("fresh")
	}
	for _, reason := range []string{
		reason3("in_keep", p, 90, 100, 90, true, 3), reason3("in_keep", p, 70, 200, 90, true, 3),
		reason3("in_keep", check3{}, 70, 100, 90, true, 3), reason3("out_keep", p, 70, 100, 90, true, 4),
		reason3("out_keep", p, 70, 100, 90, false, 3), reason3("out_keep", check3{}, 70, 100, 90, true, 3),
	} {
		if reason == "" {
			t.Fatal("improper approval")
		}
	}
}
func TestOrder3(t *testing.T) {
	b := []byte(run + " in_keep 34 100 target accepted\n")
	before := run
	run = "lab"
	defer func() { run = before }()
	b = []byte(run + " in_keep 34 100 target accepted\n")
	a, e := decode3(b, "in_keep", "target", 7, 120)
	if e != nil || a.Seq != 34 {
		t.Fatal("gap not allowed")
	}
	if _, e = decode3(b, "in_keep", "target", 35, 120); e == nil {
		t.Fatal("duplicate")
	}
}
func TestStandardAck3(t *testing.T) {
	var buf bytes.Buffer
	if reply3(&buf, "control_new", 1, 100, 110, 101, 0, 0, "accepted") != nil || buf.String() != run+" control_new 1 100 "+pod+" accepted\n" {
		t.Fatal(buf.String())
	}
}
