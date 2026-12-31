// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"grant/fence32"
)

func TestReceipt(t *testing.T) {
	pub, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sp, sk, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	b64 := base64.StdEncoding.EncodeToString
	cfg := fence32.Config{ClusterUID: "cluster", NamespaceUID: "protected", Namespace: "test", Workload: "target", Image: "local/app@sha256:" + fence32.SHA("img"), Backend: "C", JournalNamespace: "journal", JournalName: "pilot", JournalUID: "trusted", PublicKeyB64: b64(pub), SourceKeyB64: b64(sp)}
	start := time.Unix(1798710672, 362739026).UTC()
	reason, err := cfg.Reason("ata", "dep", "grant")
	if err != nil {
		t.Fatal(err)
	}
	g, e := sign(sk.Seed(), cfg.Image, "trusted", start, 0, reason)
	if e != nil {
		t.Fatal(e)
	}
	rec := fence32.Record{Binding: fence32.Binding{Backend: cfg.Backend, AssessmentUID: "ata", WorkloadUID: "dep", Image: cfg.Image, SpecHash: fence32.SHA("spec")}, Generation: 6, Version: g.Statement.Version, Issued: start, Decided: start.Add(time.Second), Expires: start.Add(12 * time.Second), Digest: g.Hash, KeyPin: fence32.SHA("\"" + cfg.SourceKeyB64 + "\""), State: "TRUSTED"}
	raw, _ := json.Marshal(rec)
	now := start.Add(2 * time.Second)
	data, e := cfg.Seal(string(raw), k, now)
	if e != nil {
		t.Fatal(e)
	}
	a := receipt{UID: cfg.JournalUID, RV: "a1", Again: "a1", AnchorUID: "anchor", Anchor: string(raw), ChannelUID: "channel", Data: data, Channel: map[string]string{"assessmentUID": "ata", "workloadUID": "dep", "image": cfg.Image, "backend": "C", "state": "TRUSTED", "generation": strconv.Itoa(6), "operational": "applied", "decidedAt": rec.Decided.Format(time.RFC3339Nano), "expiresAt": rec.Expires.Format(time.RFC3339Nano)}}
	good, _ := json.Marshal(a)
	if !matches(cfg, "ata", "dep", g, good, now) {
		t.Fatal("valid signed response rejected")
	}
	// First tick after the explicit command had occurred before the next controller GET.
	if matches(cfg, "ata", "dep", g, nil, start.Add(139404748*time.Nanosecond)) || matches(cfg, "ata", "dep", g, good, start.Add(139404748*time.Nanosecond)) {
		t.Fatal("grant overwritten before ack")
	}
	newer, _ := sign(sk.Seed(), cfg.Image, "trusted", start.Add(time.Second), g.Statement.Version, reason)
	rev, _ := cfg.Reason("ata", "dep", "revoke")
	withdrawal, _ := sign(sk.Seed(), cfg.Image, "revoked", now, g.Statement.Version, rev)
	if matches(cfg, "ata", "dep", newer, good, now) || matches(cfg, "ata", "dep", withdrawal, good, now) || matches(cfg, "ata", "other", g, good, now) || matches(cfg, "ata", "dep", g, good, rec.Expires.Add(-5*time.Millisecond)) {
		t.Fatal("prior ack, revocation, scope or expiry")
	}
	for name, change := range map[string]func(*receipt){
		"uid":        func(a *receipt) { a.UID = "wrong" },
		"revision":   func(a *receipt) { a.Again = "next" },
		"anchor":     func(a *receipt) { a.Anchor += " " },
		"generation": func(a *receipt) { a.Channel["generation"] = "5" },
		"pending":    func(a *receipt) { a.Channel["operational"] = "pending" },
		"signature":  func(a *receipt) { a.Data["signature"] = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			var f receipt
			if json.Unmarshal(good, &f) != nil {
				t.Fatal("json")
			}
			change(&f)
			changed, _ := json.Marshal(f)
			if matches(cfg, "ata", "dep", g, changed, now) {
				t.Fatal("changed ack")
			}
		})
	}
}
