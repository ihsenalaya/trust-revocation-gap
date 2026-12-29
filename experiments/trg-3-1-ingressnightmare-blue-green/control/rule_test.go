// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/policy"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func need(t *testing.T, ok bool, why string) {
	t.Helper()
	if !ok {
		t.Fatal(why)
	}
}
func TestRuleSignature(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(nil)
	must(t, e)
	s := scope{"case", namespace, identity{imageA, "da", "aa", "sa"}, identity{imageB, "db", "ab", "sb"}, hash("fixture"), true}
	now := time.Now().UTC()
	cm, e := issue(s, "drain", now, key.Seed())
	must(t, e)
	env := envelope{cm.Data["payload"], cm.Data["signature"]}
	input, e := env.verify(pub)
	must(t, e)
	need(t, input.Scope == s && input.Advisory == advisory, "bound identity")
	swapped, e := issue(s, "prepare", now.Add(time.Second), key.Seed())
	must(t, e)
	env.Payload = swapped.Data["payload"]
	_, e = env.verify(pub)
	need(t, e != nil, "mixed envelopes")
	s.DrainAllowed = false
	_, e = issue(s, "drain", now, key.Seed())
	need(t, e != nil, "missing drainage contract")
	for _, image := range []string{"registry.k8s.io/ingress-nginx/controller:v1.12.0", "", imageB} {
		s.Blue.Image = image
		_, e = issue(s, "full", now, key.Seed())
		need(t, e != nil, "tag, missing or ambiguous digest")
	}
}
func TestRuleActions(t *testing.T) {
	ep := v.EnforcementPolicy{OnUntrusted: v.ActionAudit, OnRevoked: v.ActionQuarantine}
	critical, _ := policy.Decide(trust.Untrusted, ep)
	withdrawn, _ := policy.Decide(trust.Revoked, ep)
	need(t, critical == v.ActionAudit && withdrawn == v.ActionQuarantine, "separate policy branches")
	d := 250 * time.Millisecond
	for _, e := range []error{apierrors.NewConflict(schema.GroupResource{}, "", reject), apierrors.NewTooManyRequests("test", 1), apierrors.NewServiceUnavailable("test"), reject} {
		d = delay(d, e)
	}
	need(t, d == 2*time.Second && delay(d, nil) == 250*time.Millisecond, "bounded backoff")
}
func TestRuleFlags(t *testing.T) {
	x := core.Container{Args: []string{"--validating-webhook=:8443", "--validating-webhook-certificate=/usr/local/certificates/cert", "--validating-webhook-key=/usr/local/certificates/key"}}
	need(t, validationFlags(x), "expected validation flags")
	x.Args = append(x.Args, "--validating-webhook=:0")
	need(t, !validationFlags(x), "overridden listener")
}
