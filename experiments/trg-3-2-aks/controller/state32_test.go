// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"testing"
	"time"
)

func new32(t *testing.T) *lab31 {
	l := new31(t)
	pub, sk, _ := ed25519.GenerateKey(nil)
	b64 := base64.StdEncoding.EncodeToString
	c := l.c
	c.store = state32{fence32.Config{ClusterUID: "cluster", NamespaceUID: "ns-uid", Namespace: c.ns, Workload: c.work, Image: c.image, Backend: c.backend,
		JournalNamespace: "journal-space", JournalName: "external", JournalUID: "uid-external", PublicKeyB64: b64(pub), SourceKeyB64: b64(l.key.Public().(ed25519.PublicKey))}, sk}
	must31(t, l.base.Create(bg31, &core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: "external", Namespace: "journal-space", UID: "uid-external"}, Data: map[string]string{"bootstrap": "trg32/v1"}}))
	l.emit32("grant", 1)
	return l
}
func (l *lab31) emit32(intent string, version int64) {
	var d apps.Deployment
	l.get(l.c.work, &d)
	l.now = l.now.Add(time.Second)
	status := "trusted"
	if intent == "revoke" {
		status = "revoked"
	}
	reason, e := l.c.store.config.Reason("ata-uid", string(d.UID), intent)
	must31(l.t, e)
	b64 := base64.StdEncoding.EncodeToString
	stmt := map[string]any{"subject": l.c.image, "status": status, "version": version, "issued_at": l.now.UTC().Format(time.RFC3339Nano), "reason": reason}
	msg, _ := json.Marshal(stmt)
	l.wire, _ = json.Marshal(map[string]any{"statement": stmt, "payload_b64": b64(msg), "signature_b64": b64(ed25519.Sign(l.key, msg)), "signing_key_b64": b64(l.key.Public().(ed25519.PublicKey)), "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(msg))})
}
func (l *lab31) external32() core.ConfigMap {
	j, e := l.c.snapshot32(bg31)
	must31(l.t, e)
	return j
}
func (l *lab31) check32(generation uint64, state string) {
	var anchor core.ConfigMap
	l.get(anchor31, &anchor)
	j := l.external32()
	r, e := l.c.store.config.VerifyDecision(string(j.UID), j.Data, anchor.Data["record"], l.now)
	if e != nil || r.State != state || r.Generation != generation {
		l.t.Fatalf("unexpected journal %v %v", r, e)
	}
}
func TestTRG32RestartAndDelayedConsent(t *testing.T) {
	l := new32(t)
	l.must()
	l.check32(1, "TRUSTED")
	old := l.wire
	l.emit32("renew", 2)
	l.must()
	l.check32(2, "TRUSTED")
	l.emit32("revoke", 3)
	l.must()
	l.check32(3, "REVOKED")
	l.reboot()
	l.wire = old
	l.fail()
	l.check32(3, "REVOKED")
	l.emit32("grant", 3)
	l.fail()
	l.check32(3, "REVOKED")
	l.emit32("renew", 4)
	l.fail()
	l.check32(3, "REVOKED")
	l.issue(l.c.image, "trusted", 5, l.now)
	l.fail()
	l.check32(3, "REVOKED")
	l.emit32("grant", 6)
	l.must()
	l.check32(4, "TRUSTED")
	l.now = l.now.Add(13 * time.Second)
	l.emit32("renew", 7)
	l.fail()
	l.check32(5, "Unknown")
}
func TestTRG32CAS(t *testing.T) {
	for _, code := range []int{409, 429, 503} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			l := new32(t)
			l.must()
			l.emit32("revoke", 2)
			l.faults["external"] = []int{code}
			l.fail()
			l.check32(1, "TRUSTED")
			l.must()
			l.check32(2, "REVOKED")
			l.must()
			l.check32(2, "REVOKED")
		})
	}
}
func TestTRG32InterruptedCommit(t *testing.T) {
	l := new32(t)
	l.must()
	old := l.wire
	l.emit32("revoke", 2)
	l.faults[anchor31] = []int{503}
	l.fail()
	j := l.external32()
	var anchor core.ConfigMap
	l.get(anchor31, &anchor)
	if _, e := l.c.store.config.Verify(string(j.UID), j.Data, anchor.Data["record"], l.now); e == nil {
		t.Fatal("stale grant during split")
	}
	l.wire = old
	l.reboot()
	l.fail()
	l.check32(2, "REVOKED")
	l.decision("REVOKED", "applied")
}
func TestTRG32JournalLoss(t *testing.T) {
	for _, mode := range []string{"tamper", "delete", "recreate", "reset", "owner"} {
		t.Run(mode, func(t *testing.T) {
			l := new32(t)
			l.must()
			l.emit32("revoke", 2)
			l.must()
			j := l.external32()
			switch mode {
			case "delete", "recreate":
				must31(t, l.base.Delete(bg31, &j))
				if mode == "recreate" {
					j.ResourceVersion = ""
					j.UID = "new-uid"
					must31(t, l.base.Create(bg31, &j))
				}
			default:
				switch mode {
				case "tamper":
					j.Data["record"] += " "
				case "reset":
					j.Data = map[string]string{"bootstrap": "trg32/v1"}
				case "owner":
					j.OwnerReferences = ref31("Deployment", "bad", "bad")
				}
				must31(t, l.base.Update(bg31, &j))
			}
			l.emit32("grant", 3)
			l.reboot()
			l.fail()
			l.decision("REVOKED", "applied")
		})
	}
}
func TestTRG32RecreateDeployment(t *testing.T) {
	for _, mode := range []string{"revoked", "trusted"} {
		t.Run(mode, func(t *testing.T) {
			l := new32(t)
			l.must()
			if mode == "revoked" {
				l.emit32("revoke", 2)
				l.must()
			}
			l.emit32("grant", 5) // correct key, wrong historical Deployment UID
			var d apps.Deployment
			l.get(l.c.work, &d)
			must31(t, l.base.Delete(bg31, &d))
			d.ResourceVersion = ""
			d.UID = "new-work-uid"
			must31(t, l.base.Create(bg31, &d))
			for _, name := range []string{channel31, anchor31} {
				var cm core.ConfigMap
				l.get(name, &cm)
				must31(t, l.base.Delete(bg31, &cm))
			}
			var a v.ArtifactTrustAssessment
			l.get(l.c.name, &a)
			a.Status = v.ArtifactTrustAssessmentStatus{}
			must31(t, l.base.Status().Update(bg31, &a))
			l.reboot()
			// Foreign policies are not adopted. Status may be failed, denial must persist.
			_ = l.c.step(bg31)
			state, g := "Unknown", uint64(2)
			if mode == "revoked" {
				state, g = "REVOKED", 3
			}
			l.check32(g, state)
			l.fail()
			l.check32(g, state)
			if mode == "trusted" {
				l.emit32("grant", 6)
				l.must()
				l.check32(g+1, "TRUSTED")
			}
			var got core.ConfigMap
			must31(t, l.base.Get(bg31, client.ObjectKey{Namespace: l.c.ns, Name: channel31}, &got))
			if got.Data["workloadUID"] != "new-work-uid" {
				t.Fatal("identity")
			}
		})
	}
}
