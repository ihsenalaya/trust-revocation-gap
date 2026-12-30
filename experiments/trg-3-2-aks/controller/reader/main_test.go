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

	"trg32/reader/internal/fence32"
)

func fixture(t *testing.T) (request, map[string]string, time.Time) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	src, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	c := fence32.Config{ClusterUID: "cluster", NamespaceUID: "protected", Namespace: "trg31-hc-u", Workload: "p14-work",
		Image: "example.invalid/lab@sha256:" + strings.Repeat("3", 64), Backend: "B", JournalNamespace: ns, JournalName: "p14-v32case", JournalUID: "journal",
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub), SourceKeyB64: base64.StdEncoding.EncodeToString(src)}
	at := time.Unix(1_750_000_000, 0).UTC()
	rec := fence32.Record{Binding: fence32.Binding{Backend: c.Backend, Image: c.Image, AssessmentUID: "ata", WorkloadUID: "deploy", SpecHash: strings.Repeat("a", 64)},
		Generation: 7, Version: at.UnixNano(), Issued: at, Decided: at.Add(time.Millisecond), Expires: at.Add(3 * time.Second), State: "TRUSTED",
		Digest: strings.Repeat("b", 64), KeyPin: fence32.SHA("\"" + c.SourceKeyB64 + "\"")}
	seal := func() map[string]string {
		b, _ := json.Marshal(rec)
		m, e := c.Seal(string(b), key, rec.Decided)
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	old := seal()
	rec.Generation++
	rec.Issued = at.Add(time.Second)
	rec.Version = rec.Issued.UnixNano()
	rec.Decided = rec.Issued.Add(time.Millisecond)
	rec.Expires = rec.Issued.Add(3 * time.Second)
	rec.State = "REVOKED"
	rec.Action = "evict"
	rec.Digest = strings.Repeat("c", 64)
	live := seal()
	return request{c, old, fence32.SHA(live["record"]), 8, "opaque-rv"}, live, at.Add(2 * time.Second)
}
func TestLiveBarrierWithAndWithoutExpiry(t *testing.T) {
	q, doc, at := fixture(t)
	for _, expired := range []bool{false, true} {
		if expired {
			at = at.Add(24 * time.Hour)
		}
		got, e := check(q, doc, doc, at)
		if e != nil || got["verdict"] != "PASS" || got["old_fresh_now"] == expired ||
			got["replay_rejected"] != true || got["mismatch_rejected"] != true {
			t.Fatal("unexpected gate outcome")
		}
	}
}
func TestInvalidInputNeverQualifies(t *testing.T) {
	for _, name := range []string{"scope", "uid", "signature", "rollback", "changed", "old", "hash", "generation", "future"} {
		t.Run(name, func(t *testing.T) {
			q, d, at := fixture(t)
			next := maps.Clone(d)
			switch name {
			case "scope":
				q.Scope.ClusterUID = "other"
			case "uid":
				q.Scope.JournalUID = "other"
			case "signature":
				d["signature"] = strings.Repeat("a", 88)
				next = maps.Clone(d)
			case "rollback":
				d = q.Old
				next = q.Old
				q.WithdrawalSHA256 = fence32.SHA(d["record"])
			case "changed":
				next["record"] += " "
			case "old":
				q.Old["record"] += " "
			case "hash":
				q.WithdrawalSHA256 = strings.Repeat("0", 64)
			case "generation":
				q.Generation++
			case "future":
				at = at.Add(-time.Hour)
			}
			if _, e := check(q, d, next, at); e == nil {
				t.Fatal("accepted")
			}
		})
	}
}
