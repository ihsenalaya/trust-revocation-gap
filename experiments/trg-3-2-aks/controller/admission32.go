// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"

	core "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
)

func (g *guard) journal32(ctx context.Context) (core.ConfigMap, error) {
	c := g.store
	var j core.ConfigMap
	e := g.read.Get(ctx, client.ObjectKey{Namespace: c.JournalNamespace, Name: c.JournalName}, &j)
	if e != nil {
		return j, e
	}
	if j.ResourceVersion == "" || string(j.UID) != c.JournalUID || len(j.OwnerReferences) > 0 || j.DeletionTimestamp != nil || len(j.BinaryData) > 0 ||
		j.Immutable != nil && *j.Immutable {
		return j, fence32.Err
	}
	return j, nil
}

func (g *guard) validate32(ctx context.Context, prior core.ConfigMap, raw string, generation uint64) bool {
	next, e := g.journal32(ctx)
	if e != nil || next.UID != prior.UID || next.ResourceVersion != prior.ResourceVersion || !reflect.DeepEqual(next.Data, prior.Data) {
		return false
	}
	receipt, e := g.store.Verify(string(next.UID), next.Data, raw, g.now())
	return e == nil && receipt.Generation == generation
}

// Only the separate evidence source mounts the source seed. The controller's
// journal signing seed is never present on the evidence source or the webhook.
func issueReason32(seed []byte, wasRenew bool, action string, prev signed) (string, error) {
	cfg, e := fence32.FromEnv(os.Getenv("TRG31_NAMESPACE"), os.Getenv("TRG31_WORKLOAD"), os.Getenv("TRG31_IMAGE"), os.Getenv("TRG31_BACKEND"))
	if e != nil || len(seed) != ed25519.SeedSize {
		return "", fence32.Err
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != cfg.SourceKeyB64 {
		return "", fence32.Err
	}
	ata, dep := os.Getenv("TRG32_ASSESSMENT_UID"), os.Getenv("TRG32_WORKLOAD_UID")
	intent := "grant"
	if action == "revoked" {
		intent = "revoke"
	}
	if wasRenew {
		if action != "trusted" || prev.Statement.Subject != cfg.Image || prev.Statement.Status != "trusted" ||
			!cfg.Accept(ata, dep, "trusted", prev.Statement.Reason, true) || !verifyPrior32(pub, prev) {
			return "", fence32.Err
		}
		intent = "renew"
	}
	return cfg.Reason(ata, dep, intent)
}

func verifyPrior32(pub ed25519.PublicKey, r signed) bool {
	b, e := json.Marshal(r.Statement)
	sig, x := base64.StdEncoding.Strict().DecodeString(r.Signature)
	return e == nil && x == nil && r.Bytes == base64.StdEncoding.EncodeToString(b) && r.Public == base64.StdEncoding.EncodeToString(pub) && r.Hash == fence32.SHA(string(b)) && ed25519.Verify(pub, b, sig)
}
