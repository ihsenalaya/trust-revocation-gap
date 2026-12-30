// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestTRG32Admission(t *testing.T) {
	for _, mode := range []string{"B", "C"} {
		for _, op := range []string{"ok", "missing", "invalid", "recreated", "stale", "revoked", "foreignOwner", "changedScope", "missingGate", "mutableImage", "expired"} {
			t.Run(mode+"/"+op, func(t *testing.T) {
				f := fixtureFor(mode)
				now := f.g.now()
				pk, sk, _ := ed25519.GenerateKey(nil)
				src, _, _ := ed25519.GenerateKey(nil)
				b64 := base64.StdEncoding.EncodeToString
				cfg := fence32.Config{ClusterUID: "cluster", NamespaceUID: "ns-uid", Namespace: ns, Workload: f.g.work, Image: f.g.image, Backend: mode,
					JournalNamespace: "journal-space", JournalName: "external", JournalUID: "uid-external", PublicKeyB64: b64(pk), SourceKeyB64: b64(src)}
				f.g.store = cfg
				qb, _ := json.Marshal(cfg.SourceKeyB64)
				rec := fence32.Record{Binding: fence32.Binding{Backend: mode, Image: img, WorkloadUID: "w", AssessmentUID: "a", SpecHash: fence32.SHA("spec")}, Generation: 7, Version: 4,
					Issued: now, Decided: now, Expires: now.Add(8 * time.Second), KeyPin: fence32.SHA(string(qb)), Digest: fence32.SHA("controlled evidence"), State: "TRUSTED"}
				raw, _ := json.Marshal(rec)
				f.anchor.Data["record"] = string(raw)
				if op == "revoked" {
					rec.Generation++
					rec.State = "REVOKED"
					rec.Action = "evict"
					raw, _ = json.Marshal(rec)
				}
				d, e := cfg.Seal(string(raw), sk, now)
				if e != nil {
					t.Fatal(e)
				}
				j := &core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: "external", Namespace: "journal-space", UID: "uid-external", ResourceVersion: "2"}, Data: d}
				switch op {
				case "missing":
					j.Name = "missing"
				case "invalid":
					j.Data["signature"] = "bad"
				case "recreated":
					j.UID = "new-uid"
				case "stale":
					f.pub.Data["generation"] = "6"
				case "foreignOwner":
					f.p.OwnerReferences[0].UID = "other"
				case "changedScope":
					f.g.store.ClusterUID = "other"
				case "missingGate":
					if mode == "B" {
						f.p.Spec.HostNetwork = true
					} else {
						f.p.Spec.InitContainers = nil
					}
				case "mutableImage":
					f.p.Spec.Containers[0].Image = "test:mutable"
				case "expired":
					f.g.now = func() time.Time { return now.Add(7995 * time.Millisecond) }
				}
				f.wire()
				f.g.read = fake.NewClientBuilder().WithScheme(decoderScheme()).WithObjects(f.rs, f.d, f.a, f.pub, f.anchor, j).Build()
				if cause := f.g.admit(context.Background(), f.req); (cause == "") != (op == "ok") {
					t.Fatal("unexpected admission", cause)
				}
			})
		}
	}
}
func TestTRG32Signer(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	controller, _, _ := ed25519.GenerateKey(nil)
	b64 := base64.StdEncoding.EncodeToString
	for k, v := range map[string]string{
		"TRG31_NAMESPACE": ns, "TRG31_WORKLOAD": "target", "TRG31_IMAGE": img, "TRG31_BACKEND": "C",
		"TRG32_CLUSTER_UID": "cluster", "TRG32_NAMESPACE_UID": "namespace",
		"TRG32_JOURNAL_NAMESPACE": "external", "TRG32_JOURNAL_NAME": "journal", "TRG32_JOURNAL_UID": "journal-uid",
		"TRG32_PUBLIC_KEY_B64": b64(controller), "TRG32_SOURCE_KEY_B64": b64(pub),
		"TRG32_ASSESSMENT_UID": "ata", "TRG32_WORKLOAD_UID": "dep"} {
		t.Setenv(k, v)
	}
	s := key.Seed()
	reason, e := issueReason32(s, false, "trusted", signed{})
	if e != nil {
		t.Fatal(e)
	}
	prev, e := sign(s, img, "trusted", time.Now(), 0, reason)
	if e != nil {
		t.Fatal(e)
	}
	renew, e := issueReason32(s, true, "trusted", prev)
	if e != nil || renew == reason {
		t.Fatal("renew not distinguished", e)
	}
	bad := prev
	bad.Signature = "bad"
	if _, e = issueReason32(s, true, "trusted", bad); e == nil {
		t.Fatal("tampered previous signature")
	}
	t.Setenv("TRG32_WORKLOAD_UID", "new")
	if _, e = issueReason32(s, true, "trusted", prev); e == nil {
		t.Fatal("renewed across deployment replacement")
	}
}
