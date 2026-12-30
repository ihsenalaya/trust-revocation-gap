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
	run = "trg32-tcp-a-01"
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
