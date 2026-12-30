// Package track32 records authenticated, local, per-scope observations.
// It never obtains trust from a receipt, a clock reading or a counter.
package track32

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const schema = "trg32-agent/v1"
const checkpoint = "trg32-floor/v1"
const tipSchema = "trg32-tip/v1"

type tip struct {
	Schema, Scope, Run, Key, Last string
	Index                         uint64
}

const maxRecord = 32 << 10
const maxLease = uint64(12e9)

var Err = errors.New("agent journal refused")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var token = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")

type envelope struct {
	Schema    string `json:"schema"`
	Key       string `json:"key_id"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// A Floor is for the entire protected object on this node, never one Pod.
// Deadline uses CLOCK_BOOTTIME on Boot, Decided and Expires are UTC nanoseconds.
type Withdrawal struct {
	Generation, Version, Decided uint64
	Record                       string
}

type Floor struct {
	Withdrawal                                      Withdrawal
	Scope, Session, Boot, Owners, Record            string
	Generation, Decided, Expires, Deadline, Version uint64
	Trusted                                         bool
}

type Store struct {
	dir, run, scope, session, keyID string
	signer                          ed25519.PrivateKey
	floor                           Floor
	index                           uint64
	previous                        string
	fault                           bool
}

func SHA(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (s *Store) seal(kind string, obj any) ([]byte, error) {
	payload, e := json.Marshal(obj)
	if e != nil {
		return nil, e
	}
	b, e := json.Marshal(envelope{kind, s.keyID, payload, ed25519.Sign(s.signer, payload)})
	if e != nil || len(b) > maxRecord {
		return nil, Err
	}
	return b, nil
}

func (s *Store) read(name, kind string, obj any) ([]byte, error) {
	p := filepath.Join(s.dir, name)
	fi, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxRecord {
		return nil, Err
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, maxRecord+1))
	var v envelope
	if e != nil || len(raw) > maxRecord || json.Unmarshal(raw, &v) != nil || v.Schema != kind || v.Key != s.keyID ||
		!ed25519.Verify(s.signer.Public().(ed25519.PublicKey), v.Payload, v.Signature) || json.Unmarshal(v.Payload, obj) != nil {
		return nil, Err
	}
	exact, e := json.Marshal(v)
	if e != nil || !bytes.Equal(exact, raw) {
		return nil, Err
	}
	return raw, nil
}

// The state volume is root-owned, private, locked by one agent. Never
// overwrite a report. An interrupted write leaves only an ignored temp file.
func (s *Store) durable(name string, data []byte, replace bool) error {
	if s.fault {
		return Err
	}
	f, e := os.CreateTemp(s.dir, ".pending-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	path := filepath.Join(s.dir, name)
	if replace {
		e = os.Rename(f.Name(), path)
	} else {
		e = os.Link(f.Name(), path)
	}
	if e != nil {
		return e
	}
	if e = os.Remove(f.Name()); e != nil && !replace {
		return e
	}
	return syncDir(s.dir)
}

func Open(dir, scope, session, run, keyID string, seed []byte) (*Store, error) {
	if !token.MatchString(run) || !token.MatchString(session) || !digest.MatchString(scope) || len(seed) != ed25519.SeedSize {
		return nil, Err
	}
	key := ed25519.NewKeyFromSeed(seed)
	if SHA(key.Public().(ed25519.PublicKey)) != keyID {
		return nil, Err
	}
	s := &Store{dir: dir, scope: scope, run: run, session: session, keyID: keyID, signer: key, previous: strings.Repeat("0", 64)}
	files, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	var names []string
	var haveFloor, haveReports, haveTip bool
	for _, f := range files {
		switch {
		case f.Name() == "floor.json":
			haveFloor = true
		case strings.HasPrefix(f.Name(), ".pending-"):
			continue
		case strings.HasSuffix(f.Name(), ".tip"):
			haveReports = true
			if f.Name() == run+".tip" {
				haveTip = true
			}
		case strings.HasSuffix(f.Name(), ".report"):
			haveReports = true
			if strings.HasPrefix(f.Name(), run+"@") {
				names = append(names, f.Name())
			}
		default:
			return nil, Err
		}
	}
	if haveFloor {
		var v struct {
			Schema, Key string
			Value       Floor
		}
		_, e = s.read("floor.json", checkpoint, &v)
		if e != nil || v.Schema != checkpoint || v.Key != keyID || v.Value.Scope != scope {
			return nil, Err
		}
		s.floor = v.Value
	} else {
		if haveReports {
			return nil, Err
		}
		if e = s.save(Floor{Scope: scope}); e != nil {
			return nil, e
		}
	}
	var high tip
	if haveTip {
		_, e = s.read(run+".tip", tipSchema, &high)
		if e != nil || high.Schema != tipSchema || high.Scope != scope || high.Run != run || high.Key != keyID || high.Index > uint64(len(names)) || uint64(len(names))-high.Index > 1 {
			return nil, Err
		}
	} else if len(names) != 0 {
		return nil, Err
	}
	if haveTip && high.Index == 0 && high.Last != s.previous {
		return nil, Err
	}
	sort.Strings(names)
	for _, n := range names {
		var r struct {
			Schema, Run string
			Index       uint64
			KeyID       string `json:"key_id"`
			Prev        string `json:"prev_sha256"`
			Scope       string `json:"scope_sha256"`
		}
		b, e := s.read(n, schema, &r)
		if e != nil || n != s.next() || r.Schema != schema || r.Run != run || r.KeyID != keyID || r.Scope != scope || r.Index != s.index+1 || r.Prev != s.previous {
			return nil, Err
		}
		s.previous, s.index = SHA(b), r.Index
		if s.index == high.Index && s.previous != high.Last {
			return nil, Err
		}
	}
	// One authentic orphan is possible if the agent crashed between the
	// immutable report and tip fsync. Recover it; never sign a replacement.
	if !haveTip || high.Index < s.index {
		if e = s.commitTip(); e != nil {
			return nil, e
		}
	}
	return s, nil
}

func (s *Store) commitTip() error {
	raw, e := s.seal(tipSchema, tip{tipSchema, s.scope, s.run, s.keyID, s.previous, s.index})
	if e == nil {
		e = s.durable(s.run+".tip", raw, true)
	}
	if e != nil {
		s.fault = true
	}
	return e
}

func (s *Store) next() string { return fmt.Sprintf("%s@%020d.report", s.run, s.index+1) }
func (s *Store) save(d Floor) error {
	raw, e := s.seal(checkpoint, struct {
		Schema, Key string
		Value       Floor
	}{checkpoint, s.keyID, d})
	if e == nil {
		e = s.durable("floor.json", raw, true)
	}
	if e != nil {
		s.fault = true
		return e
	}
	s.floor = d
	return nil
}

// RecordFor links an individual map observation only to the same decision
// and object identities. An old denial must not be relabelled with a new hash.
func (s *Store) RecordFor(g uint64, owners string) string {
	if g == 0 || g != s.floor.Generation || owners != s.floor.Owners {
		return ""
	}
	return s.floor.Record
}

// A signed withdrawal can arrive before the namespaced API objects converge.
// Keep its floor across a crash. This path can never grant a permission.
func (s *Store) NoteDenial(w Withdrawal) error {
	d := s.floor
	last := d.Withdrawal
	if s.fault || w.Generation == 0 || w.Decided == 0 || !digest.MatchString(w.Record) ||
		w.Generation < last.Generation || w.Generation < d.Generation ||
		(w.Generation == d.Generation && (d.Trusted || d.Record != w.Record)) {
		return Err
	}
	if w.Generation == last.Generation {
		if w != last {
			return Err
		}
		return nil
	}
	if w.Decided <= last.Decided || w.Version < last.Version {
		return Err
	}
	d.Withdrawal = w
	return s.save(d)
}

// Advance never computes a new lifetime for a duplicate decision. A restart
// must see a strictly newer authenticated decision before granting again.
func (s *Store) Advance(d Floor, now uint64) (uint64, error) {
	prev := s.floor
	d.Scope, d.Session = s.scope, s.session
	w := prev.Withdrawal
	d.Withdrawal = w
	if d.Generation < w.Generation || (w.Generation != 0 && d.Generation == w.Generation && (d.Trusted || w.Record != d.Record)) ||
		(d.Trusted && (d.Version <= w.Version || d.Decided <= w.Decided)) {
		return 0, Err
	}
	if s.fault || now == 0 || !token.MatchString(d.Boot) || !digest.MatchString(d.Owners) || !digest.MatchString(d.Record) ||
		d.Generation == 0 || d.Decided == 0 || d.Generation < prev.Generation || d.Expires <= d.Decided || d.Expires-d.Decided > maxLease ||
		(prev.Generation > 0 && prev.Owners != d.Owners && (d.Trusted || d.Generation <= prev.Generation)) {
		return 0, Err
	}
	if !d.Trusted {
		// Fail closed on unknown source, without forgetting its last seen version.
		d.Deadline = 0
		if d.Version < prev.Version {
			d.Version = prev.Version
		}
	} else if d.Version == 0 || d.Version < prev.Version || (d.Generation > prev.Generation && d.Version == prev.Version) ||
		d.Deadline <= now || d.Deadline-now > d.Expires-d.Decided {
		return 0, Err
	}
	if d.Generation == prev.Generation {
		if d.Trusted && (d.Boot != prev.Boot || d.Session != prev.Session || prev.Deadline <= now) {
			return 0, Err
		}
		d.Boot, d.Session = prev.Boot, prev.Session
		d.Deadline = prev.Deadline
		if prev != d {
			return 0, Err
		}
		// Preserve the original ceiling even when a later local wall clock
		// changes. Never give a replacement Pod a longer budget.
		return prev.Deadline, nil
	}
	if d.Decided <= prev.Decided {
		return 0, Err
	}
	if e := s.save(d); e != nil {
		return 0, e
	}
	return d.Deadline, nil
}

// Put signs the exact UTF-8 bytes in payload. The committed envelope (without
// LF) is the hash input for the next receipt. Payload metadata overrides callers.
func (s *Store) Put(event map[string]any, out io.Writer) error {
	if s.fault || out == nil || s.index == ^uint64(0) {
		return Err
	}
	if event["session"] != s.session {
		return Err
	}
	event["schema"], event["run"], event["key_id"] = schema, s.run, s.keyID
	event["index"], event["prev_sha256"], event["scope_sha256"] = s.index+1, s.previous, s.scope
	b, e := s.seal(schema, event)
	if e == nil {
		e = s.durable(s.next(), b, false)
	}
	if e != nil {
		s.fault = true
		return e
	}
	s.previous, s.index = SHA(b), s.index+1
	if e = s.commitTip(); e != nil {
		return e
	}
	n, e := out.Write(append(b, '\n'))
	if e != nil || n != len(b)+1 {
		s.fault = true
		return Err
	}
	return nil
}
