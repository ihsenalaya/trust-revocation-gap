//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"trg31/agent/internal/fence32"
	"trg31/agent/internal/track32"
)

func TestRenewal32Timing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		base := lease{Generation: 7, Grant: 1, Deadline: uint64(10 * time.Second)}
		d := startTrace32(t.Context(), base)
		ctx := context.WithValue(t.Context(), traceKey32{}, d)
		d.stage("decision")
		readError32(ctx, "transport", true)
		h := pendingHint32{single: true}
		g := d.afterClose(&h, base, 119, nil)
		boot := func() uint64 { return uint64(time.Second + time.Since(start)) }
		calls := 0
		err := g.recheck(h, t.Context(), start.Add(time.Second), boot, func(ctx context.Context) error {
			calls++
			if time.Since(start) != 125*time.Millisecond {
				t.Fatal("not 125ms")
			}
			want := start.Add(975 * time.Millisecond)
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(want) {
				t.Fatal("nominal tick")
			}
			retry := startTrace32(ctx, base.deny())
			if retry.From != 119 || retry.guard.prior != 7 {
				t.Fatal("lost deny sequence")
			}
			retry.transient = true
			next := pendingHint32{single: true}
			if retry.afterClose(&next, base, 120, nil).seq != 0 || next.until != 0 {
				t.Fatal("nested retry")
			}
			return reject
		})
		if calls != 1 || err != reject {
			t.Fatal("lost error or repeated retry")
		}
	})
}
func TestRenewal32Refusals(t *testing.T) {
	for _, why := range []string{"receipt", "multi", "authority", "floor", "nontransient", "closed", "prior-pending", "no-epoch", "no-seq", "deadline", "short", "cancel", "suspend", "conflict", "revoked"} {
		t.Run(why, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				start := time.Now()
				base := lease{Generation: 5, Grant: 1, Deadline: uint64(4 * time.Second)}
				if why == "closed" {
					base = base.deny()
				}
				if why == "prior-pending" {
					base.Pending = 1
				}
				if why == "deadline" {
					base.Deadline = uint64(time.Second)
				}
				if why == "short" {
					base.Deadline = uint64(1374 * time.Millisecond)
				}
				if why == "no-epoch" {
					base.Generation = 0
				}
				d := startTrace32(ctx, base)
				d.transient = true
				var e error
				seq := uint64(10)
				h := pendingHint32{single: true}
				switch why {
				case "receipt":
					e = reject
				case "multi":
					h.single = false
				case "authority":
					d.blocked = true
				case "floor":
					d.Stage = "floor"
				case "nontransient":
					d.transient = false
				case "no-seq":
					seq = 0
				case "cancel":
					time.AfterFunc(5*time.Millisecond, cancel)
				case "conflict":
					h.until = 1
				case "revoked":
					d.seen(fence32.Record{State: "REVOKED"}, "", time.Now())
				}
				g := d.afterClose(&h, base, seq, e)
				boot := func() uint64 {
					if why == "suspend" && time.Since(start) > 0 {
						return base.Deadline
					}
					return uint64(time.Second + time.Since(start))
				}
				if g.recheck(h, ctx, start.Add(time.Second), boot, func(context.Context) error { t.Fatal("unexpected retry"); return nil }) != nil {
					t.Fatal("unwarranted error")
				}
			})
		})
	}
}

func TestRenewal32Authority(t *testing.T) {
	c, b, r, m, f, j, k := authorityFixture(t)
	at := time.Unix(0, int64(m.UTC)).UTC()
	pub, signer, _ := ed25519.GenerateKey(rand.Reader)
	store, err := track32.Open(t.TempDir(), f.ScopeHash(), uuid(19), "test", track32.SHA(pub), signer.Seed())
	if err != nil {
		t.Fatal(err)
	}
	s := &service{cfg: c, proof: &evidence{authority: f, store: store}}
	makeVersion := func(g uint64, revoked bool) (cm, response) {
		var doc fence32.Record
		if json.Unmarshal([]byte(r.Record), &doc) != nil {
			t.Fatal("base record")
		}
		doc.Generation = g
		doc.Version = int64(g) - 1
		doc.Issued = at.Add(time.Duration(int64(g)-6) * time.Second)
		doc.Decided = doc.Issued
		doc.Expires = doc.Issued.Add(12 * time.Second)
		if revoked {
			doc.State = "REVOKED"
			doc.Action = "quarantine"
		}
		answer := r
		answer.Data = maps.Clone(r.Data)
		answer.Data["state"] = doc.State
		answer.Data["generation"] = map[uint64]string{5: "5", 6: "6"}[g]
		answer.Data["decidedAt"] = doc.Decided.Format(time.RFC3339Nano)
		answer.Data["expiresAt"] = doc.Expires.Format(time.RFC3339Nano)
		raw, _ := json.Marshal(doc)
		answer.Record = string(raw)
		jj := j
		jj.Metadata.ResourceVersion = answer.Data["generation"]
		var e error
		jj.Data, e = f.Seal(answer.Record, k, at)
		if e != nil || verifyJournal(f, jj, jj, answer, at) != nil {
			t.Fatal("signed fixture")
		}
		return jj, answer
	}
	if verifyJournal(f, j, j, r, at) != nil {
		t.Fatal("initial")
	}
	original, err := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if err != nil {
		t.Fatal(err)
	}
	original.Deadline, err = s.remember(r, m)
	if err != nil {
		t.Fatal(err)
	}
	next, renew := makeVersion(5, false)
	s.reading32 = startTrace32(t.Context(), original)
	if s.notice(j, at) != nil || s.notice(next, at) != nil || verifyJournal(f, j, next, r, at) == nil {
		t.Fatal("mixed bracket accepted")
	}
	d := s.reading32
	d.bracket(j, next, r, nil)
	if !d.transient || d.Stage != "journal_changed" || d.blocked {
		t.Fatal("unrecognized publication race")
	}
	h := pendingHint32{single: true}
	old := original.deny()
	g := d.afterClose(&h, original, 119, nil)
	if g.seq == 0 || g.floor != 5 || g.until != original.Deadline {
		t.Fatal("lost watermark")
	}
	if x, e := transition(c, old, b, r, m, true); e != nil || x.Grant != 0 {
		t.Fatal("replayed same generation")
	}
	ctx := context.WithValue(t.Context(), retryKey32{}, g)
	s.reading32 = startTrace32(ctx, old)
	if s.notice(next, at) != nil || s.notice(next, at) != nil || verifyJournal(f, next, next, renew, at) != nil {
		t.Fatal("fresh bracket")
	}
	checked := s.reading32
	checked.Stage = "verified"
	cutoff, e := s.remember(renew, m)
	if e != nil {
		t.Fatal("floor")
	}
	applied, e := transition(c, old, b, renew, m, true)
	applied.Deadline = min(applied.Deadline, cutoff)
	if e != nil || applied.Grant != 1 || !checked.grantOK(old, applied, renew, m.Boot) {
		t.Fatal("valid signed renewal not eligible")
	}
	for _, why := range []string{"expired", "rollback", "old-grant", "new-pod", "new-cgroup", "proof", "clock", "view", "old-deadline", "sig", "binding"} {
		v, x, record, tick, trace := old, applied, renew, m.Boot, *checked
		switch why {
		case "expired":
			tick = applied.Deadline
		case "old-deadline":
			tick = old.Deadline
		case "rollback":
			x.Generation = old.Generation
		case "old-grant":
			v.Grant = 1
		case "new-pod":
			x.Pod = id(uuid(33))
		case "new-cgroup":
			x.Parent++
		case "proof":
			record.Record += " "
		case "clock":
			tick = 0
		case "view":
			trace.seenCount = 1
		case "sig":
			trace.Stage = "second_auth"
		case "binding":
			x.Runtime = hash("changed")
		}
		if trace.grantOK(v, x, record, tick) {
			t.Fatal(why)
		}
	}
	if verifyJournal(f, next, next, renew, at.Add(11*time.Second-5*time.Millisecond)) == nil {
		t.Fatal("expired new proof")
	}
	// Revocation between the two reads must be persisted even though that
	// attempt cannot authorize anything. Neither replay nor a new app can undo it.
	deny, rev := makeVersion(6, true)
	s.reading32 = startTrace32(ctx, old)
	if s.notice(next, at) != nil || s.notice(deny, at) != nil {
		t.Fatal("withdrawal not persisted")
	}
	if verifyJournal(f, next, deny, renew, at) == nil || !s.reading32.blocked {
		t.Fatal("withdrawal crossed")
	}
	if _, err = s.remember(renew, m); err == nil {
		t.Fatal("newer recorded withdrawal lost")
	}
	if verifyJournal(f, deny, deny, rev, at) != nil {
		t.Fatal("withdrawal invalid")
	}
	state, e := transition(c, old, b, rev, m, false)
	if e != nil || state.Grant != 0 || state.Pending != 0 || state.Generation != 6 {
		t.Fatal("withdrawal")
	}
	if x, e := transition(c, state, b, renew, m, true); e == nil || x.Grant != 0 {
		t.Fatal("revoked renewal reopened")
	}
}
func TestRenewal32SignedDiagnostics(t *testing.T) {
	c, b, r, m, f, _, _ := authorityFixture(t)
	state, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil {
		t.Fatal(e)
	}
	d := startTrace32(t.Context(), state)
	d.Gets = []getTrace32{{"journal", 200, 450, true}, {"ata", 460, 500, false}}
	d.Start = 190
	d.End = 520
	d.Stage = "ata_transport"
	body := map[string]any{"session": uuid(51), "seq": uint64(1), "reason": "decision_unavailable", "allow": false}
	d.attach(body, "decision_unavailable")
	pub, signer, _ := ed25519.GenerateKey(rand.Reader)
	store, err := track32.Open(t.TempDir(), f.ScopeHash(), uuid(51), "test", track32.SHA(pub), signer.Seed())
	var output bytes.Buffer
	if err != nil || store.Put(body, &output) != nil {
		t.Fatal("signed diagnostic")
	}
	var env struct{ Payload, Signature, Schema string }
	if json.Unmarshal(output.Bytes(), &env) != nil || env.Schema != "trg32-agent/v1" {
		t.Fatal("changed schema")
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	sig, _ := base64.StdEncoding.DecodeString(env.Signature)
	if !ed25519.Verify(pub, payload, sig) {
		t.Fatal("signature")
	}
	var data map[string]any
	if json.Unmarshal(payload, &data) != nil || data["reason"] != "decision_unavailable" {
		t.Fatal("changed reason")
	}
	encoded, _ := json.Marshal(data["read32"])
	for _, s := range []string{b.Pod, b.Assessment, b.Workload, b.Runtime, c.Namespace, c.Node, "secret", "token", "https", "image", "digest"} {
		if strings.Contains(string(encoded), s) {
			t.Fatal("private metadata in technical fields")
		}
	}
	if !strings.Contains(string(encoded), "ata_transport") || !strings.Contains(string(encoded), "after_ns") {
		t.Fatal("missing diagnostic")
	}
	body = map[string]any{}
	d.attach(body, "trusted")
	if len(body) > 0 {
		t.Fatal("normal record modified")
	}
}

func TestRenewal32ChannelReadRaces(t *testing.T) {
	c, b, r, m, f, j, k := authorityFixture(t)
	at := time.Unix(0, int64(m.UTC)).UTC()
	old, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil {
		t.Fatal(e)
	}
	var doc fence32.Record
	if json.Unmarshal([]byte(r.Record), &doc) != nil {
		t.Fatal("record")
	}
	doc.Generation++
	doc.Version++
	doc.Decided = at
	doc.Issued = at
	data, _ := json.Marshal(doc)
	fresh := j
	fresh.Metadata.ResourceVersion = "fresh"
	fresh.Data, e = f.Seal(string(data), k, at)
	if e != nil {
		t.Fatal(e)
	}
	channel := cm{Metadata: metadata{Namespace: c.Namespace, Name: "trg31-decision", UID: r.UID, ResourceVersion: "one"}, Data: r.Data}
	anchor := cm{Metadata: metadata{Namespace: c.Namespace, Name: "trg31-anchor", UID: r.Anchor, ResourceVersion: "two"}, Data: map[string]string{"record": string(data)}}
	for _, test := range []struct {
		name, stage string
		retry       bool
	}{
		{"mixed", "channel_mixed", true},
		{"behind", "channel_behind", true},
		{"channel", "decision_again_changed", true},
		{"anchor", "anchor_again_changed", true},
		{"foreign", "decision_again_invalid", false},
		{"unchanged", "decision_again_invalid", false},
		{"untrusted", "decision_again_invalid", false},
		{"signature", "second_auth", false},
		{"http403", "decision_http", false},
		{"cancel", "cancelled", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := startTrace32(t.Context(), old)
			ctx := context.WithValue(t.Context(), traceKey32{}, d)
			s := service{cfg: c, proof: &evidence{authority: f}, reading32: d}
			if s.notice(fresh, at) != nil {
				t.Fatal("signature")
			}
			repeat := channel
			repeat.Metadata.ResourceVersion = "changed"
			switch test.name {
			case "mixed":
				d.mixed(c, channel, anchor)
			case "behind":
				if s.notice(fresh, at) != nil || verifyJournal(f, fresh, fresh, r, at) == nil {
					t.Fatal("old channel matched")
				}
				d.bracket(fresh, fresh, r, nil)
			case "channel":
				d.changed(c, channel, repeat)
			case "anchor":
				other := anchor
				other.Metadata.ResourceVersion = "new"
				d.changed(c, anchor, other)
			case "foreign":
				repeat.Metadata.UID = uuid(56)
				d.changed(c, channel, repeat)
			case "unchanged":
				d.changed(c, channel, channel)
			case "untrusted":
				repeat.Data = maps.Clone(channel.Data)
				repeat.Data["state"] = "REVOKED"
				d.changed(c, channel, repeat)
			case "signature":
				tampered := fresh
				tampered.Data = maps.Clone(tampered.Data)
				tampered.Data["signature"] = "invalid"
				if s.notice(tampered, at) == nil {
					t.Fatal("tampered authorization")
				}
				d.bracket(fresh, tampered, r, nil)
			case "http403":
				d.stage("decision")
				readError32(ctx, "http", false)
			case "cancel":
				d.bracket(fresh, fresh, r, context.Canceled)
			}
			h := pendingHint32{single: true}
			g := d.afterClose(&h, old, 119, nil)
			if d.Stage != test.stage || (g.seq != 0) != test.retry {
				t.Fatal(d.Stage, g.seq)
			}
		})
	}
}
