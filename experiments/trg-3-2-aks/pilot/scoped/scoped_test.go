package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trg31/agent/fence32"
)

func TestSignedProgression(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	secondary, _, _ := ed25519.GenerateKey(rand.Reader)
	b64 := base64.StdEncoding.EncodeToString
	cfg := fence32.Config{ClusterUID: "cluster", NamespaceUID: "protected", Namespace: "trg31-hc-u", Workload: "scope", Image: "test.azurecr.io/trg/test@sha256:" + strings.Repeat("3", 64), Backend: "C", JournalNamespace: "trg31-hc-a", JournalUID: "11111111-1234-1234-1234-000000000001", JournalName: "trg32-link-u-01", PublicKeyB64: b64(pub), SourceKeyB64: b64(secondary)}
	s := chain{cfg: cfg}
	pod = "11111111-1234-1234-1234-000000000011"
	t.Setenv("TRG32_WORKLOAD_UID", "deployment")
	t.Setenv("TRG32_ASSESSMENT_UID", "assessment")
	var first envelope
	for i, state := range expected {
		now := time.Now().UTC().Add(time.Duration(i) * time.Second)
		r := fence32.Record{Binding: fence32.Binding{Backend: "C", AssessmentUID: "assessment", WorkloadUID: "deployment", Image: cfg.Image, SpecHash: strings.Repeat("a", 64)},
			Generation: uint64(10 + i), Version: int64(1 + i), Issued: now, Decided: now, Expires: now.Add(10 * time.Second), Digest: strings.Repeat("b", 64), KeyPin: fence32.SHA("\"" + cfg.SourceKeyB64 + "\""), State: state}
		if state == "REVOKED" {
			r.Action = "quarantine"
		}
		b, _ := json.Marshal(r)
		m, e := cfg.Seal(string(b), key, now)
		if e != nil {
			t.Fatal(e)
		}
		x := envelope{UID: cfg.JournalUID, RV: "rv", Again: "rv", AnchorUID: "11111111-1234-1234-1234-000000000002", TargetUID: pod, ContainerID: "containerd://" + strings.Repeat("c", 64), Anchor: string(b), Data: m}
		if _, e = s.validate(x, now); e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			first = x
		}
		if i == 2 {
			if _, e = s.validate(first, now); e == nil {
				t.Fatal("old grant")
			}
		}
		for _, mutate := range []func(*envelope){
			func(x *envelope) { x.Again = "wrong" }, func(x *envelope) { x.TargetUID = "other" },
			func(x *envelope) { x.Anchor = "other" }, func(x *envelope) { x.UID = "other" },
			func(x *envelope) { x.Data = map[string]string{"signature": "bad", "record": string(b)} },
		} {
			y := x
			mutate(&y)
			if _, e = s.validate(y, now); e == nil {
				t.Fatal("admitted mismatch")
			}
		}
		if state == "TRUSTED" {
			if _, e = s.validate(x, now.Add(6*time.Second)); e == nil {
				t.Fatal("too little remaining")
			}
		}
		s.last = r
		s.cid = x.ContainerID
		s.anchor = x.AnchorUID
		s.pos++
	}
}
func TestMalformedEnvelope(t *testing.T) {
	for _, s := range []string{"{", "{}{}", "{\"other\":1}", strings.Repeat(" ", 20001)} {
		if _, e := parse([]byte(s)); e == nil {
			t.Fatal("malformed")
		}
	}
}
