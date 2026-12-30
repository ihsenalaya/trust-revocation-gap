// SPDX-License-Identifier: Apache-2.0
package fence32

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestTRG32Seal(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	source, _, _ := ed25519.GenerateKey(nil)
	enc := base64.StdEncoding.EncodeToString
	cfg := Config{"cluster", "namespace-id", "test", "work", "test/app@sha256:" + strings.Repeat("a", 64), "C", "system", "external", "journal", enc(pub), enc(source)}
	now := time.Now().UTC()
	r := Record{Binding{"C", "ata", "work-id", cfg.Image, SHA("spec")}, 7, 4, now, now, now.Add(8 * time.Second), SHA("test"), SHA(quoted(cfg.SourceKeyB64)), "TRUSTED", ""}
	b, _ := json.Marshal(r)
	data, e := cfg.Seal(string(b), key, now)
	if e != nil {
		t.Fatal(e)
	}
	x, e := cfg.Verify("journal", data, string(b), now)
	if e != nil || x.State != "TRUSTED" || x.Generation != 7 || x.RecordSHA256 != SHA(string(b)) {
		t.Fatal(e)
	}
	for _, test := range []string{"scope", "image", "workload", "anchor", "key", "sig", "wrong-uid", "ttl", "future", "unknown-field", "expired", "recreated"} {
		t.Run(test, func(t *testing.T) {
			changed := cfg
			at, uid, raw := now, "journal", string(b)
			d := map[string]string{"signature": data["signature"], "record": data["record"]}
			switch test {
			case "scope":
				changed.NamespaceUID = "new"
			case "image":
				changed.Image = "test/app@sha256:" + strings.Repeat("b", 64)
			case "workload":
				changed.Workload = "other"
			case "anchor":
				raw += " "
			case "key":
				changed.PublicKeyB64 = changed.SourceKeyB64
			case "sig":
				d["signature"] = strings.Repeat("A", 88)
			case "wrong-uid":
				uid = "other"
			case "ttl":
				at = r.Expires.Add(-5 * time.Millisecond)
			case "future":
				at = now.Add(-time.Nanosecond)
			case "unknown-field":
				d["unknown"] = "test"
			case "expired":
				at = r.Expires.Add(time.Second)
			case "recreated":
				uid = "other"
				changed.JournalUID = uid
			}
			if _, err := changed.VerifyDecision(uid, d, raw, at); err == nil {
				t.Fatal("unverified")
			}
		})
	}
	r.State, r.Action = "REVOKED", "quarantine"
	b, _ = json.Marshal(r)
	d, e := cfg.Seal(string(b), key, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = cfg.Verify("journal", d, string(b), now); e == nil {
		t.Fatal("revoke became grant")
	}
	if _, e = cfg.VerifyDecision("journal", d, string(b), now.Add(time.Hour)); e != nil {
		t.Fatal("revocation expired", e)
	}
	if _, e = cfg.Seal(string(b)+" ", key, now); e == nil {
		t.Fatal("non-canonical record")
	}
}
