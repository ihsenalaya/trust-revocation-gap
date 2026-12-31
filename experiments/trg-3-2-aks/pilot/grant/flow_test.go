// SPDX-License-Identifier: Apache-2.0
// Local isolated regression only. Never deployed.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"grant/fence32"
)

func TestFullFlow(t *testing.T) {
	if root != "./state" {
		t.Fatal("requires offline harness")
	}
	must(os.Mkdir(root, 0700))
	pub, k, err := ed25519.GenerateKey(nil)
	must(err)
	sp, sk, e := ed25519.GenerateKey(nil)
	must(e)
	must(os.WriteFile(root+"/seed", sk.Seed(), 0600))
	b64 := base64.StdEncoding.EncodeToString
	for key, value := range map[string]string{
		"TRG31_IMAGE": "lab/source@sha256:" + fence32.SHA("subject"), "TRG31_BACKEND": "C", "TRG31_NAMESPACE": "protected", "TRG31_WORKLOAD": "dep",
		"TRG32_CLUSTER_UID": "cluster", "TRG32_NAMESPACE_UID": "namespace", "TRG32_JOURNAL_NAME": "run", "TRG32_JOURNAL_UID": "journal", "TRG32_JOURNAL_NAMESPACE": "system",
		"TRG32_PUBLIC_KEY_B64": b64(pub), "TRG32_SOURCE_KEY_B64": b64(sp), "TRG32_ASSESSMENT_UID": "ata", "TRG32_WORKLOAD_UID": "deployment",
	} {
		t.Setenv(key, value)
	}
	c, a, d, e := scope()
	must(e)
	read := func() signed {
		raw, e := os.ReadFile(root + "/latest")
		must(e)
		var s signed
		must(json.Unmarshal(raw, &s))
		return s
	}
	ack := func(g signed, generation uint64) {
		t.Helper()
		now := time.Now().UTC()
		rec := fence32.Record{Binding: fence32.Binding{Backend: c.Backend, AssessmentUID: a, WorkloadUID: d, Image: c.Image, SpecHash: fence32.SHA("spec")}, Generation: generation, Version: g.Statement.Version, Issued: time.Unix(0, g.Statement.Version).UTC(), Decided: now, Expires: time.Unix(0, g.Statement.Version).UTC().Add(12 * time.Second), Digest: g.Hash, KeyPin: fence32.SHA("\"" + c.SourceKeyB64 + "\""), State: "TRUSTED"}
		raw, e := json.Marshal(rec)
		must(e)
		data, e := c.Seal(string(raw), k, now)
		must(e)
		doc, e := json.Marshal(map[string]any{"UID": c.JournalUID, "RV": "opaque", "Again": "opaque", "AnchorUID": "root", "Anchor": string(raw), "channelUID": "channel", "Data": data, "channel": map[string]string{"assessmentUID": a, "workloadUID": d, "image": c.Image, "backend": "C", "state": "TRUSTED", "generation": strconv.FormatUint(generation, 10), "operational": "applied", "decidedAt": rec.Decided.Format(time.RFC3339Nano), "expiresAt": rec.Expires.Format(time.RFC3339Nano)}})
		must(e)
		file, e := os.CreateTemp(root, "ack-")
		must(e)
		defer file.Close()
		_, e = file.Write(doc)
		must(e)
		_, e = file.Seek(0, 0)
		must(e)
		before := os.Stdin
		os.Stdin = file
		defer func() { os.Stdin = before }()
		acknowledge()
	}
	publish("trusted")
	opening := read()
	publish("renew")
	if read() != opening {
		t.Fatal("opening overwritten")
	}
	ack(opening, 1)
	publish("renew")
	if read() == opening {
		t.Fatal("acked renewal failed")
	}
	publish("revoked")
	denied := read()
	publish("renew")
	if read() != denied || denied.Statement.Status != "revoked" {
		t.Fatal("renewal without grant")
	}
	publish("trusted")
	restore := read()
	publish("renew")
	if read() != restore {
		t.Fatal("new grant lost on unacknowledged renewal")
	}
	ack(restore, 4)
	publish("renew")
	renewed := read()
	if renewed == restore || !verifyPrior32(sp, renewed) || !c.Accept(a, d, "trusted", renewed.Statement.Reason, true) || c.Accept(a, d, "trusted", renewed.Statement.Reason, false) {
		t.Fatal("renew not properly scoped")
	}
}
