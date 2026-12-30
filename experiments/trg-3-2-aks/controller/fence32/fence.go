// SPDX-License-Identifier: Apache-2.0
// Package fence32 authenticates the high-water mark, never a Pod grant.
// No network, Kubernetes, clock or private-key dependency in the reader.
package fence32

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	Err    = errors.New("TRG32 decision fence rejected")
	id     = regexp.MustCompile("^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$|^[a-z0-9]$")
	image  = regexp.MustCompile("^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$")
	hashRE = regexp.MustCompile("^[0-9a-f]{64}$")
)

type Config struct {
	ClusterUID, NamespaceUID, Namespace, Workload, Image, Backend string
	JournalNamespace, JournalName, JournalUID                     string
	PublicKeyB64, SourceKeyB64                                    string
}

type Receipt struct {
	Generation   uint64
	RecordSHA256 string
	Expires      time.Time
	State        string
}

// Same field order and spelling as record31. Keep the 3.1 wire representation.
type Binding struct{ Backend, AssessmentUID, WorkloadUID, Image, SpecHash string }
type Record struct {
	Binding                       Binding
	Generation                    uint64
	Version                       int64
	Issued, Decided, Expires      time.Time
	Digest, KeyPin, State, Action string
}

func FromEnv(namespace, workload, image, backend string) (Config, error) {
	get := func(k string) string { return os.Getenv("TRG32_" + k) }
	c := Config{get("CLUSTER_UID"), get("NAMESPACE_UID"), namespace, workload, image, backend,
		get("JOURNAL_NAMESPACE"), get("JOURNAL_NAME"), get("JOURNAL_UID"), get("PUBLIC_KEY_B64"), get("SOURCE_KEY_B64")}
	if !c.valid() {
		return Config{}, Err
	}
	return c, nil
}

func key(b string) ed25519.PublicKey {
	p, err := base64.StdEncoding.Strict().DecodeString(b)
	if err != nil || len(p) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(p) != b {
		return nil
	}
	return p
}

func (c Config) valid() bool {
	for _, s := range []string{c.ClusterUID, c.NamespaceUID, c.Namespace, c.Workload, c.JournalNamespace, c.JournalName, c.JournalUID} {
		if !id.MatchString(s) || strings.Contains(s, "..") {
			return false
		}
	}
	return c.Namespace != c.JournalNamespace && c.JournalUID != c.NamespaceUID && c.ClusterUID != c.JournalUID && c.ClusterUID != c.NamespaceUID &&
		image.MatchString(c.Image) && (c.Backend == "B" || c.Backend == "C") && key(c.PublicKeyB64) != nil && key(c.SourceKeyB64) != nil && c.PublicKeyB64 != c.SourceKeyB64
}
func SHA(s string) string { v := sha256.Sum256([]byte(s)); return hex.EncodeToString(v[:]) }
func (c Config) ScopeHash() string {
	b, _ := json.Marshal(c)
	return SHA("TRG32/scope/v1\n" + string(b))
}
func (c Config) message(raw string) []byte {
	return []byte("TRG32/decision/v1\n" + c.ScopeHash() + "\n" + raw)
}

func (c Config) parse(raw string, now time.Time) (Record, error) {
	var r Record
	if !c.valid() || len(raw) > 8192 || json.Unmarshal([]byte(raw), &r) != nil {
		return Record{}, Err
	}
	b, _ := json.Marshal(r)
	if string(b) != raw || r.Binding.Image != c.Image || r.Binding.Backend != c.Backend ||
		!id.MatchString(r.Binding.AssessmentUID) || !id.MatchString(r.Binding.WorkloadUID) ||
		r.Binding.AssessmentUID == r.Binding.WorkloadUID || !hashRE.MatchString(r.Binding.SpecHash) ||
		r.Generation == 0 || r.Generation == ^uint64(0) || r.Version < 0 || r.Decided.IsZero() || r.Decided.After(now) ||
		!r.Expires.After(r.Decided) || r.Expires.Sub(r.Decided) > 12*time.Second {
		return Record{}, Err
	}
	if r.Version == 0 {
		if r.State != "Unknown" || r.KeyPin != "" || r.Digest != "" || !r.Issued.IsZero() {
			return Record{}, Err
		}
	} else if r.Issued.IsZero() || r.Issued.After(r.Decided) || r.KeyPin != SHA(quoted(c.SourceKeyB64)) || !hashRE.MatchString(r.Digest) {
		return Record{}, Err
	}
	switch r.State {
	case "TRUSTED":
		if r.Action != "" || r.Expires.Sub(r.Issued) > 12*time.Second {
			return Record{}, Err
		}
	case "REVOKED":
		if r.Action != "evict" && r.Action != "quarantine" {
			return Record{}, Err
		}
	case "Unknown", "DEGRADED", "UNTRUSTED":
		if r.Action != "quarantine" {
			return Record{}, Err
		}
	default:
		return Record{}, Err
	}
	return r, nil
}
func quoted(s string) string { b, _ := json.Marshal(s); return string(b) }

// Seal is called by the controller only. A cooperating CAS on resourceVersion is
// essential. Signing a document does not establish that it is the latest one.
func (c Config) Seal(raw string, private ed25519.PrivateKey, now time.Time) (map[string]string, error) {
	if _, err := c.parse(raw, now); err != nil || len(private) != ed25519.PrivateKeySize || !private.Public().(ed25519.PublicKey).Equal(key(c.PublicKeyB64)) {
		return nil, Err
	}
	return map[string]string{"record": raw, "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, c.message(raw)))}, nil
}

// Open retains the version floor even for a TRUSTED record whose lease expired.
// It is used only for controller recovery, never to grant access.
func (c Config) Open(uid string, data map[string]string, now time.Time) (Record, error) {
	if !c.valid() || uid != c.JournalUID || len(data) != 2 || len(data["record"]) > 8192 || len(data["signature"]) != 88 {
		return Record{}, Err
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(data["signature"])
	if e != nil || !ed25519.Verify(key(c.PublicKeyB64), c.message(data["record"]), sig) {
		return Record{}, Err
	}
	return c.parse(data["record"], now)
}

func (c Config) VerifyDecision(uid string, data map[string]string, anchorRecord string, now time.Time) (Receipt, error) {
	r, e := c.Open(uid, data, now)
	if e != nil || data["record"] != anchorRecord || (r.State == "TRUSTED" && !r.Expires.After(now.Add(5*time.Millisecond))) {
		return Receipt{}, Err
	}
	return Receipt{r.Generation, SHA(anchorRecord), r.Expires, r.State}, nil
}
func (c Config) Verify(uid string, data map[string]string, anchorRecord string, now time.Time) (Receipt, error) {
	r, e := c.VerifyDecision(uid, data, anchorRecord, now)
	if e != nil || r.State != "TRUSTED" {
		return Receipt{}, Err
	}
	return r, nil
}
