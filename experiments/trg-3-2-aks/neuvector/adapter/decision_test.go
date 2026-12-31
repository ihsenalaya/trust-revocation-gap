// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func nvFixture(t *testing.T, run string) *lab31 {
	l := nvBase(t)
	c := l.c
	pub, key, e := ed25519.GenerateKey(nil)
	must31(t, e)
	encode := base64.StdEncoding.EncodeToString
	c.store = state32{fence32.Config{ClusterUID: "cluster", NamespaceUID: "ns-uid", Namespace: c.ns,
		Workload: c.work, Image: c.image, Backend: c.backend, JournalNamespace: "trg31-hc-u", JournalName: run,
		JournalUID: "uid-external", PublicKeyB64: encode(pub), SourceKeyB64: encode(l.key.Public().(ed25519.PublicKey))}, key}
	must31(t, l.base.Create(bg31, &core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: run, Namespace: "trg31-hc-u", UID: "uid-external"},
		Data: map[string]string{"bootstrap": "trg32/v1"}}))
	t.Setenv("TRG31_CILIUM", "0")
	t.Setenv("TRG32_NV_ENGINE", nvEngines[run])
	var d apps.Deployment
	l.get(c.work, &d)
	tm := &d.Spec.Template
	tm.Labels["trg32.io/trial"] = run
	tm.Labels["trg32.io/role"] = "target"
	no := false
	tm.Spec.AutomountServiceAccountToken = &no
	if nvEngines[run] == "TRG32" {
		tm.Spec.InitContainers = []core.Container{{Name: "trg31-gate"}}
	}
	must31(t, l.base.Update(bg31, &d))
	l.emit32("grant", 1)
	return l
}

func TestNV32PairedPublication(t *testing.T) {
	for _, run := range []string{"nv32h-01-1", "nv32h-01-2"} {
		t.Run(run, func(t *testing.T) {
			l := nvFixture(t, run)
			l.must()
			l.check32(1, "TRUSTED")
			l.decision("TRUSTED", "applied")
			l.scale(1)
			l.pod("p")
			initial := l.wire
			l.emit32("revoke", 2)
			l.must()
			l.check32(2, "REVOKED")
			l.decision("REVOKED", "pending")
			var ata v.ArtifactTrustAssessment
			l.get("assessment", &ata)
			for _, cond := range ata.Status.Conditions {
				if cond.Type == "TRG31Applied" && cond.Status != m.ConditionFalse {
					t.Fatal("unobserved release or enforcement")
				}
			}
			var policies netv1.NetworkPolicyList
			must31(t, l.base.List(bg31, &policies))
			var d apps.Deployment
			l.get("target", &d)
			if len(policies.Items) != 0 || l.evictions != 0 || *d.Spec.Replicas != 1 {
				t.Fatal("local actuator")
			}
			l.reboot()
			l.wire = initial
			l.fail()
			l.check32(2, "REVOKED")
			l.decision("REVOKED", "pending")
			l.emit32("renew", 3)
			l.fail()
			l.check32(2, "REVOKED")
			l.emit32("grant", 4)
			l.must()
			l.check32(3, "TRUSTED")
			l.decision("TRUSTED", "applied")
		})
	}
}

func TestNV32Scope(t *testing.T) {
	if len(nvEngines) != 16 {
		t.Fatal("plan")
	}
	for run, engine := range nvEngines {
		t.Run(run, func(t *testing.T) {
			l := nvFixture(t, run)
			must31(t, l.c.nvScope())
			t.Setenv("TRG32_NV_ENGINE", map[string]string{"NeuVector": "TRG32", "TRG32": "NeuVector"}[engine])
			l.fail()
			if l.external32().Data["record"] != "" {
				t.Fatal("wrong engine committed a decision")
			}
		})
	}
}

func TestNV32Reject(t *testing.T) {
	for _, test := range []string{"cilium", "run", "domain", "journal", "action", "gate", "token", "label", "multiple", "pod", "unsigned"} {
		t.Run(test, func(t *testing.T) {
			l := nvFixture(t, "nv32h-01-2")
			var d apps.Deployment
			l.get("target", &d)
			switch test {
			case "cilium":
				l.c.cilium = true
			case "run":
				l.c.store.config.JournalName = "nv32h-09-2"
			case "domain":
				l.c.ns = "foreign"
			case "journal":
				l.c.store.config.JournalNamespace = l.c.ns
			case "action":
				var a v.ArtifactTrustAssessment
				l.get("assessment", &a)
				a.Spec.EnforcementPolicy.OnRevoked = v.ActionEvict
				must31(t, l.base.Update(bg31, &a))
			case "gate":
				d.Spec.Template.Spec.InitContainers = []core.Container{{Name: "trg31-gate"}}
			case "token":
				d.Spec.Template.Spec.AutomountServiceAccountToken = nil
			case "label":
				d.Spec.Template.Labels["trg32.io/trial"] = "nv32h-08-2"
			case "multiple":
				*d.Spec.Replicas = 2
			case "pod":
				l.pod("one")
				l.pod("two")
			case "unsigned":
				l.wire = []byte("{}")
			}
			must31(t, l.base.Update(bg31, &d))
			l.fail()
			var policies netv1.NetworkPolicyList
			must31(t, l.base.List(bg31, &policies))
			if len(policies.Items) > 0 || l.evictions > 0 {
				t.Fatal("side effect")
			}
		})
	}
}
