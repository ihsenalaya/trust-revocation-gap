package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// fakeControlledEvidenceConfig lets tests fix the resolved baseURL/pinned
// key without a real ConfigMap - the ConfigMap-reading path itself
// (ConfigMapControlledEvidenceConfig) is a thin, direct client.Get call
// identical in shape to the already-covered ConfigMapRevocationRegistry,
// not re-tested here.
type fakeControlledEvidenceConfig struct {
	baseURL             string
	trustedPublicKeyB64 string
	err                 error
}

func (f fakeControlledEvidenceConfig) Resolve(ctx context.Context) (string, string, error) {
	return f.baseURL, f.trustedPublicKeyB64, f.err
}

// signedFixture builds a real, byte-for-byte valid signedStatementResponse
// using Go's own crypto/ed25519 - this is the exact wire shape
// scripts/phase10/evidence_source.py's _sign() produces, reconstructed here
// so this test suite does not depend on a Python subprocess to exercise
// the collector's parsing and verification logic (a separate, real
// cross-language interop check lives in
// scripts/phase10/test_evidence_source.py, which this Go collector code
// was written against).
func signedFixture(t *testing.T, priv ed25519.PrivateKey, subject, status string, version int64) ([]byte, string) {
	t.Helper()
	statement := map[string]any{
		"subject":   subject,
		"status":    status,
		"version":   version,
		"issued_at": "2026-08-10T00:00:00+00:00",
		"reason":    "test fixture",
	}
	payload, err := json.Marshal(statement) // Go's map marshal sorts keys; exact byte match with Python's canonical form is irrelevant here since THIS process both signs and is verified by the same collector logic on the Go side.
	if err != nil {
		t.Fatalf("marshal statement: %v", err)
	}
	sig := ed25519.Sign(priv, payload)
	sum := sha256.Sum256(payload)
	pub := priv.Public().(ed25519.PublicKey)
	resp := map[string]any{
		"statement":      json.RawMessage(payload),
		"payload_b64":    base64.StdEncoding.EncodeToString(payload),
		"signature_b64":  base64.StdEncoding.EncodeToString(sig),
		"signing_key_b64": base64.StdEncoding.EncodeToString(pub),
		"payload_sha256": hex.EncodeToString(sum[:]),
	}
	body, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	return body, base64.StdEncoding.EncodeToString(pub)
}

func TestControlledEvidenceCollector_ValidSignatureRevoked(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_ = pub
	body, pubB64 := signedFixture(t, priv, "subj-1", "revoked", 2)

	c := ControlledEvidenceCollector{
		Client: &fakeHTTPDoer{status: 200, body: string(body)},
		Config: fakeControlledEvidenceConfig{baseURL: "http://evidence.test", trustedPublicKeyB64: pubB64},
	}
	ev, err := c.Collect(context.Background(), "subj-1")
	if err != nil {
		t.Fatalf("expected a valid, correctly-signed statement to be accepted, got error: %v", err)
	}
	if ev.Verdict != trust.Revoked {
		t.Fatalf("expected Revoked, got %v", ev.Verdict)
	}
}

func TestControlledEvidenceCollector_ValidSignatureTrusted(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	body, pubB64 := signedFixture(t, priv, "subj-1", "trusted", 1)

	c := ControlledEvidenceCollector{
		Client: &fakeHTTPDoer{status: 200, body: string(body)},
		Config: fakeControlledEvidenceConfig{baseURL: "http://evidence.test", trustedPublicKeyB64: pubB64},
	}
	ev, err := c.Collect(context.Background(), "subj-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted, got %v", ev.Verdict)
	}
}

func TestControlledEvidenceCollector_WrongKeySignature_Rejected(t *testing.T) {
	// Signed by an attacker's real key, not the pinned one - the signature
	// is internally self-consistent (a real Ed25519 signature over the
	// payload it claims), which is exactly why the pinned-key check must be
	// independent of "does some key verify this", not merely "is this
	// bundle internally consistent".
	_, attackerPriv, _ := ed25519.GenerateKey(nil)
	_, pinnedPriv, _ := ed25519.GenerateKey(nil)
	body, _ := signedFixture(t, attackerPriv, "subj-1", "trusted", 1)
	_, pinnedPubB64 := signedFixture(t, pinnedPriv, "subj-1", "trusted", 1)

	c := ControlledEvidenceCollector{
		Client: &fakeHTTPDoer{status: 200, body: string(body)},
		Config: fakeControlledEvidenceConfig{baseURL: "http://evidence.test", trustedPublicKeyB64: pinnedPubB64},
	}
	if _, err := c.Collect(context.Background(), "subj-1"); err == nil {
		t.Fatal("expected a statement signed by a non-pinned key to be rejected, got no error")
	}
}

func TestControlledEvidenceCollector_TamperedPayload_Rejected(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	body, pubB64 := signedFixture(t, priv, "subj-1", "revoked", 2)

	// Flip the presented statement's status without re-signing - the
	// attack this collector's independent payload-vs-statement check
	// exists specifically to catch (see controlledevidence.go's verify()).
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	// A generic map[string]any decode turns the nested "statement" object
	// into another map[string]any, not a json.RawMessage - it only stays
	// raw when the destination field's static type says so.
	stmt := raw["statement"].(map[string]any)
	stmt["status"] = "trusted"
	tamperedBody, _ := json.Marshal(raw)

	c := ControlledEvidenceCollector{
		Client: &fakeHTTPDoer{status: 200, body: string(tamperedBody)},
		Config: fakeControlledEvidenceConfig{baseURL: "http://evidence.test", trustedPublicKeyB64: pubB64},
	}
	if _, err := c.Collect(context.Background(), "subj-1"); err == nil {
		t.Fatal("expected a tampered (unsigned) statement mismatch to be rejected, got no error")
	}
}

func TestControlledEvidenceCollector_MissingConfig_IsAConfigError(t *testing.T) {
	c := ControlledEvidenceCollector{Client: &fakeHTTPDoer{}}
	if _, err := c.Collect(context.Background(), "subj-1"); err == nil {
		t.Fatal("expected an error when Config is nil")
	}
}
