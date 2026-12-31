//go:build linux

// Additional offline test for the staged agent. Never copied into the image.
package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"trg31/agent/internal/fence32"
)

func TestRenewal3RealClockSplit(t *testing.T) {
	c, b, r, m, f, j, key := authorityFixture(t)
	now := time.Now().UTC()
	m.UTC = uint64(now.UnixNano())
	var prev fence32.Record
	if err := json.Unmarshal([]byte(r.Record), &prev); err != nil {
		t.Fatal(err)
	}
	prev.Issued = now.Add(-2 * time.Second)
	prev.Decided = prev.Issued
	prev.Expires = prev.Issued.Add(12 * time.Second)
	wire, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	r.Record = string(wire)
	r.Data["decidedAt"] = prev.Decided.Format(time.RFC3339Nano)
	r.Data["expiresAt"] = prev.Expires.Format(time.RFC3339Nano)
	j.Data, err = f.Seal(r.Record, key, now)
	if err != nil {
		t.Fatal(err)
	}
	old, err := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if err != nil || old.Grant != 1 {
		t.Fatal("old")
	}
	s := service{proof: &evidence{authority: f}}
	s.reading32 = startTrace32(t.Context(), old)
	if s.notice(j, now) != nil {
		t.Fatal("first journal")
	}
	data := map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}
	decision := cm{metadata{Name: "trg31-decision", Namespace: c.Namespace, UID: r.UID, ResourceVersion: "11", Labels: data}, r.Data}
	next := prev
	next.Generation++
	next.Version++
	next.Issued = next.Issued.Add(time.Second)
	next.Decided = next.Issued
	next.Expires = next.Issued.Add(12 * time.Second)
	msg, _ := json.Marshal(next)
	anchor := cm{metadata{Name: "trg31-anchor", Namespace: c.Namespace, UID: r.Anchor, ResourceVersion: "12", Labels: data}, map[string]string{"record": string(msg)}}
	var ata assessment
	ata.Metadata.UID = b.Assessment
	if fenced(c, ata, decision, anchor) {
		t.Fatal("mixed authority accepted")
	}
	d := s.reading32
	d.mixed(c, decision, anchor)
	if d.Stage != "channel_mixed" || !d.transient || d.gate.ahead != hash(string(msg)) {
		t.Fatal("missing bounded hint")
	}
	h := pendingHint32{single: true}
	if d.afterClose(&h, old, 233, reject).seq != 0 {
		t.Fatal("failed receipt")
	}
	gate := d.afterClose(&h, old, 233, nil)
	if gate.seq != 233 || gate.floor != prev.Generation {
		t.Fatal("changed watermark")
	}
	denied := old.deny()
	tr := startTrace32(context.WithValue(t.Context(), retryKey32{}, gate), denied)
	x, e := transition(c, denied, b, r, m, true)
	if e != nil || x.Grant != 0 || tr.grantOK(denied, x, r, m.Boot) {
		t.Fatal("stale authorization")
	}
	forged := j
	forged.Data = map[string]string{"record": string(msg), "signature": j.Data["signature"]}
	s.reading32 = tr
	if s.notice(forged, time.Now()) == nil || tr.seenCount != 0 {
		t.Fatal("unsigned successor")
	}
	forged.Data, e = f.Seal(string(msg), key, now)
	if e != nil || s.notice(forged, time.Now()) != nil || tr.seenCount != 1 {
		t.Fatal("signed successor")
	}
	if tr.grantOK(denied, x, r, m.Boot) {
		t.Fatal("one observation")
	}
	// A correct binding with a mismatched anchor is not a publication hint.
	malformed := anchor
	malformed.Metadata.UID = uuid(39)
	check := startTrace32(t.Context(), old)
	check.seen(prev, r.Record, now)
	check.mixed(c, decision, malformed)
	if check.Stage != "channel_fence" || check.transient {
		t.Fatal("unbound proof")
	}
}
