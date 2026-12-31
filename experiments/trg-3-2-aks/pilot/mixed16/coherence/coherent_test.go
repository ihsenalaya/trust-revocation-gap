//go:build linux

package main

import (
	"context"
	"encoding/json"
	"maps"
	"testing"
	"testing/synctest"
	"time"
	"trg31/agent/internal/fence32"
)

func TestStrictCoherence(t *testing.T) {
	c, b, r, m, f, j, key := authorityFixture(t)
	now := time.Now().UTC()
	m.UTC = uint64(now.UnixNano())
	var prev fence32.Record
	if e := json.Unmarshal([]byte(r.Record), &prev); e != nil {
		t.Fatal(e)
	}
	prev.Issued = now.Add(-2 * time.Second)
	prev.Decided = prev.Issued
	prev.Expires = prev.Issued.Add(12 * time.Second)
	data, _ := json.Marshal(prev)
	r.Record = string(data)
	r.Data["decidedAt"] = prev.Decided.Format(time.RFC3339Nano)
	r.Data["expiresAt"] = prev.Expires.Format(time.RFC3339Nano)
	old, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil || old.Grant != 1 {
		t.Fatal("old")
	}
	newer := prev
	newer.Generation++
	newer.Version++
	newer.Issued = now.Add(-time.Second)
	newer.Decided = newer.Issued
	newer.Expires = newer.Issued.Add(12 * time.Second)
	wire, _ := json.Marshal(newer)
	j.Data, e = f.Seal(string(wire), key, now)
	if e != nil {
		t.Fatal(e)
	}
	d := startTrace32(t.Context(), old)
	s := service{proof: &evidence{authority: f}, reading32: d}
	bad := j
	bad.Data = maps.Clone(j.Data)
	bad.Data["record"] = r.Record
	if s.notice(bad, now) == nil || d.journalHash != "" {
		t.Fatal("unverified marker")
	}
	if s.notice(j, now) != nil {
		t.Fatal("journal")
	}
	labels := map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}
	a := cm{metadata{Name: "trg31-anchor" + idleSuffix32, Namespace: c.Namespace, UID: r.Anchor, ResourceVersion: "r2", Labels: labels}, map[string]string{"record": string(wire)}}
	md := cm{metadata{Name: "trg31-decision" + idleSuffix32, Namespace: c.Namespace, UID: r.UID, ResourceVersion: "r1", Labels: labels}, r.Data}
	d.mixed(c, md, a)
	if d.Stage != "channel_mixed" || d.Early == nil || d.Early.Journal != 5 || d.Early.Decision != 4 ||
		d.Early.JournalRecord != fence32.SHA(string(wire)) || d.Early.AnchorRecord != d.Early.JournalRecord ||
		d.Early.DecisionData != mapHash32(md.Data) || d.Early.JournalData != mapHash32(j.Data) {
		t.Fatal("signed suggestion")
	}
	for _, kind := range []string{"uid", "pending", "unauth", "conflict", "ambiguous", "partial", "revoked", "extra", "jump", "late", "closed", "nested", "rollback"} {
		t.Run(kind, func(t *testing.T) {
			x, y, w := *d, md, a
			y.Data = maps.Clone(md.Data)
			w.Data = maps.Clone(a.Data)
			at := now
			switch kind {
			case "uid":
				w.Metadata.UID = uuid(38)
			case "pending":
				y.Data["operational"] = "pending"
			case "unauth":
				x.journalHash = ""
			case "conflict":
				x.blocked = true
			case "ambiguous":
				x.seenCount++
			case "partial":
				w.Data["record"] += " "
			case "revoked":
				y.Data["state"] = "REVOKED"
			case "extra":
				y.Data["unknown"] = "1"
			case "jump":
				x.gate.floor++
			case "late":
				at = prev.Expires.Add(-5 * time.Millisecond)
			case "closed":
				x.prev.Grant = 0
			case "nested":
				x.From = 7
			case "rollback":
				x.gate.prior--
			}
			if x.coherentHint(c, y, w, at) != nil {
				t.Fatal("invalid early retry")
			}
		})
	}
	h := pendingHint32{single: true}
	if d.afterClose(&h, old, 244, reject).seq != 0 {
		t.Fatal("failed receipt")
	}
	g := d.afterClose(&h, old, 244, nil)
	if !g.eager || g.seq != 244 || g.ahead != hash(string(wire)) {
		t.Fatal("missing hint")
	}
	deny := old.deny()
	tr := startTrace32(context.WithValue(t.Context(), retryKey32{}, g), deny)
	tr.Stage = "verified"
	rr := r
	rr.Record = string(wire)
	rr.Data = maps.Clone(r.Data)
	rr.Data["generation"] = "5"
	rr.Data["decidedAt"] = newer.Decided.Format(time.RFC3339Nano)
	rr.Data["expiresAt"] = newer.Expires.Format(time.RFC3339Nano)
	l, e := transition(c, deny, b, rr, m, true)
	if e != nil || l.Grant != 1 || verifyJournal(f, j, j, rr, now) != nil {
		t.Fatal("fresh")
	}
	s.reading32 = tr
	if s.notice(j, now) != nil || tr.grantOK(deny, l, rr, m.Boot) {
		t.Fatal("single observation")
	}
	if s.notice(j, now) != nil || !tr.grantOK(deny, l, rr, m.Boot) {
		t.Fatal("verified successor")
	}
	if tr.grantOK(deny, l, rr, g.until) || tr.grantOK(old, l, rr, m.Boot) {
		t.Fatal("deadline or missing closure")
	}
	tr.guard.ahead = hash("changed")
	if tr.grantOK(deny, l, rr, m.Boot) {
		t.Fatal("wrong successor")
	}
}

func TestCoherenceTiming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		h := pendingHint32{single: true, until: uint64(5 * time.Second)}
		g := retryGate32{seq: 244, prior: 62, floor: 63, eager: true, digest: hash("proof"), ahead: hash("proof"), until: h.until}
		boot := func() uint64 { return uint64(time.Second + time.Since(start)) }
		calls := 0
		check := func(ctx context.Context) error {
			calls++
			if !time.Now().Equal(start) {
				t.Fatal("waited")
			}
			deadline, ok := ctx.Deadline()
			if !ok || !deadline.Equal(start.Add(850*time.Millisecond)) {
				t.Fatal("I/O widened")
			}
			if ctx.Value(retryKey32{}).(retryGate32).seq != 244 {
				t.Fatal("lost prior refusal")
			}
			return reject
		}
		if g.recheck(h, t.Context(), start.Add(399*time.Millisecond), boot, check) != nil || calls != 0 {
			t.Fatal("insufficient margin")
		}
		if g.recheck(h, t.Context(), start.Add(time.Second), boot, check) != reject || calls != 1 {
			t.Fatal("retry")
		}
		g.ahead = hash("other")
		if g.recheck(h, t.Context(), start.Add(time.Second), boot, check) != reject || calls != 1 {
			t.Fatal("mismatch")
		}
	})
}
