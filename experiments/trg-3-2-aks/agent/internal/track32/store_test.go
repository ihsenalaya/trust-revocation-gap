package track32

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixture struct {
	dir, scope, keyID string
	pub               ed25519.PublicKey
	seed              []byte
}

func setup(t *testing.T) *fixture {
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return &fixture{t.TempDir(), SHA([]byte("lab")), SHA(p), p, k.Seed()}
}
func (f *fixture) open(t *testing.T, session string) *Store {
	t.Helper()
	s, e := Open(f.dir, f.scope, session, "run-1", f.keyID, f.seed)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func (f *fixture) mustReject(t *testing.T) {
	if _, e := Open(f.dir, f.scope, "session", "run-1", f.keyID, f.seed); e == nil {
		t.Fatal("corrupt store accepted")
	}
}
func sample() Floor {
	return Floor{Boot: "boot-1", Owners: SHA([]byte("outer")), Record: SHA([]byte("decision")), Generation: 4, Decided: 1000, Expires: 1500, Deadline: 600, Version: 2, Trusted: true}
}
func TestRatchetAndReplacement(t *testing.T) {
	f := setup(t)
	s := f.open(t, "session")
	a := sample()
	if d, e := s.Advance(a, 100); e != nil || d != 600 {
		t.Fatalf("first %d %v", d, e)
	}
	// Replacing a Pod cannot restart the authorization timer.
	a.Deadline = 680
	if d, e := s.Advance(a, 200); e != nil || d != 600 {
		t.Fatal("lease extended")
	}
	if _, e := s.Advance(a, 600); e == nil {
		t.Fatal("expired lease")
	}
	b := a
	b.Generation++
	b.Trusted = false
	b.Decided++
	b.Record = SHA([]byte("withdrawn"))
	b.Version++
	if d, e := s.Advance(b, 205); e != nil || d != 0 {
		t.Fatal("withdrawal rejected")
	}
	s = f.open(t, "restart")
	if _, e := s.Advance(a, 210); e == nil {
		t.Fatal("replayed approval across pods")
	}
	a.Generation = b.Generation
	a.Version = b.Version
	a.Decided = b.Decided
	if _, e := s.Advance(a, 210); e == nil {
		t.Fatal("changed record with same generation")
	}
	a.Generation++
	a.Decided++
	if _, e := s.Advance(a, 210); e == nil {
		t.Fatal("stale authorization version")
	}
	a.Version++
	a.Record = SHA([]byte("fresh"))
	if _, e := s.Advance(a, 210); e != nil {
		t.Fatal("fresh decision", e)
	}
}
func TestRefuseRestartSameGrant(t *testing.T) {
	f := setup(t)
	s := f.open(t, "one")
	d := sample()
	if _, e := s.Advance(d, 100); e != nil {
		t.Fatal(e)
	}
	if _, e := f.open(t, "restart").Advance(d, 101); e == nil {
		t.Fatal("restarted")
	}
}
func TestBindings(t *testing.T) {
	for label, mutate := range map[string]func(*Floor){
		"boot":                      func(d *Floor) { d.Boot = "boot-2" },
		"older":                     func(d *Floor) { d.Generation-- },
		"different ata or workload": func(d *Floor) { d.Owners = SHA([]byte("swap")); d.Generation++; d.Decided++ },
		"body":                      func(d *Floor) { d.Record = SHA([]byte("changed")) },
		"old":                       func(d *Floor) { d.Generation++ },
		"too long":                  func(d *Floor) { d.Expires = d.Decided + maxLease + 1 },
		"malformed":                 func(d *Floor) { d.Deadline = 0 },
		"invalid generation":        func(d *Floor) { d.Generation = 0 },
	} {
		t.Run(label, func(t *testing.T) {
			s := setup(t).open(t, "one")
			d := sample()
			if _, e := s.Advance(d, 100); e != nil {
				t.Fatal(e)
			}
			mutate(&d)
			if _, e := s.Advance(d, 100); e == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestEmitAndReopen(t *testing.T) {
	f := setup(t)
	s := f.open(t, "first")
	last := strings.Repeat("0", 64)
	for i, session := range []string{"first", "second", "second"} {
		if i == 1 {
			s = f.open(t, session)
		}
		var out bytes.Buffer
		fields := map[string]any{"session": session, "ingress_drops": 31, "egress_pass": 8, "index": 55}
		if e := s.Put(fields, &out); e != nil {
			t.Fatal(e)
		}
		saved, e := os.ReadFile(filepath.Join(f.dir, "run-1@0000000000000000000"+string(rune('1'+i))+".report"))
		if e != nil || !bytes.Equal(append(saved, '\n'), out.Bytes()) {
			t.Fatal("missing durable exact envelope", e)
		}
		var v envelope
		if json.Unmarshal(saved, &v) != nil || v.Schema != schema || v.Key != f.keyID || !ed25519.Verify(f.pub, v.Payload, v.Signature) {
			t.Fatal("signature")
		}
		var p map[string]any
		if json.Unmarshal(v.Payload, &p) != nil || p["index"] != float64(i+1) || p["prev_sha256"] != last || p["scope_sha256"] != f.scope ||
			p["session"] != session || p["ingress_drops"] != float64(31) || p["egress_pass"] != float64(8) {
			t.Fatal("body")
		}
		v.Payload[1] ^= 1
		if ed25519.Verify(f.pub, v.Payload, v.Signature) {
			t.Fatal("altered")
		}
		last = SHA(saved)
	}
}
func TestJournalGapsAndCorruption(t *testing.T) {
	for _, which := range []string{"gap", "tail", "tip", "truncated", "floor", "signer", "wrong scope", "wrong run", "alias"} {
		t.Run(which, func(t *testing.T) {
			f := setup(t)
			s := f.open(t, "s")
			first := filepath.Join(f.dir, s.next())
			for range 2 {
				if e := s.Put(map[string]any{"session": "s"}, io.Discard); e != nil {
					t.Fatal(e)
				}
			}
			var e error
			switch which {
			case "gap":
				e = os.Remove(first)
			case "tail":
				e = os.Remove(filepath.Join(f.dir, "run-1@00000000000000000002.report"))
			case "tip":
				e = os.Truncate(filepath.Join(f.dir, "run-1.tip"), 11)
			case "truncated":
				e = os.Truncate(first, 7)
			case "floor":
				e = os.Truncate(filepath.Join(f.dir, "floor.json"), 13)
			case "signer":
				f.seed[0] ^= 1
			case "wrong scope":
				f.scope = SHA([]byte("wrong"))
			case "wrong run":
				if _, e := Open(f.dir, f.scope, "s", "../bad", f.keyID, f.seed); e == nil {
					t.Fatal("path traversal")
				}
				return
			case "alias":
				e = os.Link(first, filepath.Join(f.dir, s.next()))
			}
			if e != nil {
				t.Fatal(e)
			}
			f.mustReject(t)
		})
	}
}

type lost struct{}

func (lost) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestPersistenceBeforeEmission(t *testing.T) {
	f := setup(t)
	s := f.open(t, "s")
	evt := map[string]any{"session": "s"}
	if s.Put(evt, lost{}) == nil || s.Put(evt, io.Discard) == nil {
		t.Fatal("output failure ignored")
	}
	if f.open(t, "restart").index != 1 {
		t.Fatal("lost signed receipt")
	}
}
func TestNoOverwrite(t *testing.T) {
	f := setup(t)
	s := f.open(t, "s")
	path := filepath.Join(f.dir, s.next())
	if os.WriteFile(path, []byte("existing"), 0600) != nil {
		t.Fatal("fixture")
	}
	if s.Put(map[string]any{"session": "s"}, io.Discard) == nil {
		t.Fatal("overwrite")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "existing" {
		t.Fatal("changed")
	}
}

func TestRecoverBeforeTipFsync(t *testing.T) {
	f := setup(t)
	s := f.open(t, "first")
	path := filepath.Join(f.dir, "run-1.tip")
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if s.Put(map[string]any{"session": "first"}, io.Discard) != nil {
		t.Fatal("append")
	}
	if os.WriteFile(path, b, 0600) != nil {
		t.Fatal("fixture")
	}
	if f.open(t, "restart").index != 1 {
		t.Fatal("lost committed record after crash")
	}
}

func TestRebindOnlyAfterSignedDenial(t *testing.T) {
	f := setup(t)
	s := f.open(t, "session")
	a := sample()
	if _, e := s.Advance(a, 100); e != nil {
		t.Fatal(e)
	}
	a.Generation++
	a.Decided++
	a.Owners = SHA([]byte("replacement owners"))
	a.Version++
	if _, e := s.Advance(a, 110); e == nil {
		t.Fatal("rebound to new owners without withdrawal")
	}
	a.Trusted = false
	if _, e := s.Advance(a, 110); e != nil {
		t.Fatal(e)
	}
	a.Trusted = true
	a.Generation++
	a.Decided++
	a.Record = SHA([]byte("new explicit decision"))
	if _, e := s.Advance(a, 110); e == nil {
		t.Fatal("old statement")
	}
	a.Version++
	if _, e := s.Advance(a, 110); e != nil {
		t.Fatal(e)
	}
}

func TestNoticeBeforeLocalPublication(t *testing.T) {
	f := setup(t)
	s := f.open(t, "one")
	a := sample()
	if _, e := s.Advance(a, 100); e != nil {
		t.Fatal(e)
	}
	if s.RecordFor(a.Generation, "wrong") != "" || s.RecordFor(a.Generation, a.Owners) != a.Record {
		t.Fatal("owner join")
	}
	w := Withdrawal{Generation: a.Generation + 2, Version: a.Version + 2, Decided: a.Decided + 2, Record: SHA([]byte("withdraw"))}
	if e := s.NoteDenial(w); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Advance(a, 101); e == nil {
		t.Fatal("same session stale grant")
	}
	s = f.open(t, "restart")
	a.Generation++
	a.Decided++
	a.Version++
	if _, e := s.Advance(a, 103); e == nil {
		t.Fatal("older decision after restart")
	}
	a.Generation++
	a.Decided++
	a.Version++
	if _, e := s.Advance(a, 104); e == nil {
		t.Fatal("contradictory approval")
	}
	a.Trusted = false
	a.Record = w.Record
	if _, e := s.Advance(a, 104); e != nil {
		t.Fatal("withdrawal", e)
	}
	if s.RecordFor(a.Generation-1, a.Owners) != "" || s.RecordFor(a.Generation, a.Owners) != w.Record {
		t.Fatal("stale hash")
	}
}
