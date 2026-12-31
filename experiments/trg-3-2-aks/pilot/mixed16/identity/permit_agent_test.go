//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestPermitScoped(t *testing.T) {
	key, sk, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(key)
	run := "trg32-pilot-c-16"
	makeRaw := func(allow bool) []byte {
		b, _ := json.Marshal(map[string]any{"run": run, "pod_uid": "p", "boot_id": "b", "image": "im", "allow": allow, "applied": true, "pending": false})
		data, _ := json.Marshal(map[string]any{"schema": "trg32-agent/v1", "key_id": hex.EncodeToString(h[:]), "payload": b, "signature": ed25519.Sign(sk, b)})
		return append(data, '\n')
	}
	for _, v := range []bool{false, true} {
		b := makeRaw(v)
		if deniedPermit32(b, key, run, "p", "im", "b") == v || deniedPermit32(b, key, run, "x", "im", "b") || deniedPermit32(b, key, run, "p", "im", "y") {
			t.Fatal("scope")
		}
		b[0] = 0
		if deniedPermit32(b, key, run, "p", "im", "b") {
			t.Fatal("corrupt")
		}
	}
	if os.Geteuid() != 0 {
		return
	}
	d := t.TempDir()
	if os.Chmod(d, 0755) != nil {
		t.Fatal("dir")
	}
	for _, v := range []bool{true, false} {
		b := makeRaw(v)
		if e := writePermit(d, b); e != nil {
			t.Fatal(e)
		}
		name := filepath.Join(d, permitName)
		got, err := os.ReadFile(name)
		if err != nil || string(got) != string(b) {
			t.Fatal("mismatch")
		}
		if fi, e := os.Stat(name); e != nil || fi.Mode().Perm() != 0444 {
			t.Fatal("mode")
		}
	}
	if os.WriteFile(filepath.Join(d, "other"), nil, 0600) != nil || writePermit(d, makeRaw(false)) == nil {
		t.Fatal("foreign entry")
	}
}
