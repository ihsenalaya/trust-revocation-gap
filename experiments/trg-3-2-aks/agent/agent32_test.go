//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"trg31/agent/internal/fence32"
	"trg31/agent/internal/track32"
)

func authorityFixture(t *testing.T) (config, binding, response, moment, fence32.Config, cm, ed25519.PrivateKey) {
	t.Helper()
	c, b, r, m := fixture()
	pub, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	src, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	f := fence32.Config{ClusterUID: uuid(20), NamespaceUID: uuid(21), Namespace: c.Namespace, Workload: c.Workload, Image: c.Image, Backend: "C",
		JournalNamespace: "authority", JournalName: "floor", JournalUID: uuid(22), PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		SourceKeyB64: base64.StdEncoding.EncodeToString(src)}
	now := time.Unix(0, int64(m.UTC)).UTC()
	rec := fence32.Record{
		Binding:    fence32.Binding{Backend: "C", Image: c.Image, AssessmentUID: b.Assessment, WorkloadUID: b.Workload, SpecHash: strings.Repeat("3", 64)},
		Generation: 4, Version: 3, Issued: now.Add(-2 * time.Second), Decided: now.Add(-2 * time.Second), Expires: now.Add(10 * time.Second),
		Digest: strings.Repeat("4", 64), KeyPin: fence32.SHA("\"" + f.SourceKeyB64 + "\""), State: "TRUSTED",
	}
	raw, _ := json.Marshal(rec)
	r.Record = string(raw)
	data, e := f.Seal(r.Record, k, now)
	if e != nil {
		t.Fatal(e)
	}
	j := cm{metadata{Namespace: f.JournalNamespace, Name: f.JournalName, UID: f.JournalUID, ResourceVersion: "opaque-rv"}, data}
	return c, b, r, m, f, j, k
}

func TestSignedJournalBrackets(t *testing.T) {
	c, b, r, m, f, j, _ := authorityFixture(t)
	now := time.Unix(0, int64(m.UTC)).UTC()
	if verifyJournal(f, j, j, r, now) != nil {
		t.Fatal("valid signed authority")
	}
	var ata assessment
	ata.Metadata.UID = b.Assessment
	labels := map[string]string{selector: c.Workload, "trg31.io/assessment": b.Assessment, "trg31.io/workload": b.Workload, "trg31.io/manager": "controller31"}
	meta := func(name, id string) metadata {
		return metadata{Namespace: c.Namespace, Name: name, UID: id, ResourceVersion: "1", Labels: labels}
	}
	decision := cm{meta("trg31-decision", r.UID), r.Data}
	anchor := cm{meta("trg31-anchor", r.Anchor), map[string]string{"record": r.Record}}
	if !fenced(c, ata, decision, anchor) {
		t.Fatal("incompatible with original binding")
	}
	for _, key := range []string{"uid", "rv", "deleted", "signature", "scope", "generation", "state", "expiry", "substitution", "body"} {
		t.Run(key, func(t *testing.T) {
			first, last := j, j
			last.Data = maps.Clone(j.Data)
			cfg, answer, tick := f, r, now
			answer.Data = maps.Clone(r.Data)
			switch key {
			case "uid":
				last.Metadata.UID = uuid(61)
			case "rv":
				last.Metadata.ResourceVersion = "other"
			case "deleted":
				val := "deleted"
				first.Metadata.DeletionTimestamp = &val
			case "signature":
				last.Data["signature"] = strings.Repeat("A", 88)
				first.Data = last.Data
			case "scope":
				cfg.NamespaceUID = uuid(99)
			case "generation":
				answer.Data["generation"] = "5"
			case "state":
				answer.Data["state"] = "REVOKED"
			case "expiry":
				tick = tick.Add(10*time.Second - 5*time.Millisecond)
			case "substitution":
				answer.Record += " "
			case "body":
				last.Data["record"] += " "
			}
			if verifyJournal(cfg, first, last, answer, tick) == nil {
				t.Fatal("accepted altered authorization")
			}
		})
	}
}

func TestNewPodAfterRevocationAndRestart(t *testing.T) {
	c, b, r, m, f, j, k := authorityFixture(t)
	dir := t.TempDir()
	pub, signer, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	start := func(session string) *service {
		store, e := track32.Open(dir, f.ScopeHash(), session, "test", track32.SHA(pub), signer.Seed())
		if e != nil {
			t.Fatal(e)
		}
		return &service{cfg: c, session: session, proof: &evidence{authority: f, store: store}}
	}
	svc := start(uuid(10))
	at := time.Unix(0, int64(m.UTC)).UTC()
	if verifyJournal(f, j, j, r, at) != nil {
		t.Fatal("fixture authority")
	}
	cut, e := svc.remember(r, m)
	if e != nil || cut != m.Boot+uint64(10*time.Second-5*time.Millisecond) {
		t.Fatal("lease", cut, e)
	}
	old, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true)
	if e != nil || old.Grant != 1 {
		t.Fatal("initial")
	}
	old.Deadline = cut
	rev := r
	rev.Data = maps.Clone(r.Data)
	var rec fence32.Record
	if json.Unmarshal([]byte(r.Record), &rec) != nil {
		t.Fatal("record")
	}
	rec.Generation++
	rec.Version++
	rec.Decided = at
	rec.Issued = at
	rec.State = "REVOKED"
	rec.Action = "quarantine"
	rec.Digest = strings.Repeat("5", 64)
	raw, _ := json.Marshal(rec)
	rev.Record = string(raw)
	rev.Data["generation"] = "5"
	rev.Data["state"] = rec.State
	rev.Data["decidedAt"] = at.Format(time.RFC3339Nano)
	jj := j
	jj.Data, e = f.Seal(rev.Record, k, at)
	if e != nil || verifyJournal(f, jj, jj, rev, at) != nil {
		t.Fatal("signed withdrawal", e)
	}
	if svc.notice(jj, at) != nil {
		t.Fatal("withdrawal before local anchor")
	}
	svc = start(uuid(9))
	if _, e = svc.remember(r, m); e == nil {
		t.Fatal("rollback between journal CAS and namespaced publication")
	}
	if err := svc.notice(jj, at); err != nil {
		t.Fatal("recovery", err)
	}
	if cut, e = svc.remember(rev, m); e != nil || cut != 0 {
		t.Fatal("unexpected permission")
	}
	next, e := transition(c, old, b, rev, m, false)
	if e != nil || next.Generation != 5 || next.Grant != 0 {
		t.Fatal("withdrawal not applied")
	}
	svc = start(uuid(11))
	b.Pod = uuid(33)
	b.Parent += 100
	b.Child += 100
	b.Runtime = "containerd://" + strings.Repeat("e", 64)
	// The original per-Pod algorithm alone has no knowledge of the previous Pod.
	if x, e := transition(c, initial(c, b.Pod, b.Parent), b, r, m, true); e != nil || x.Grant != 1 {
		t.Fatal("invalid replay fixture")
	}
	if _, e = svc.remember(r, m); e == nil {
		t.Fatal("old signed approval replayed onto new Pod")
	}
	if cut, e = svc.remember(rev, m); e != nil || cut != 0 {
		t.Fatal("withdrawal not retained")
	}
}
