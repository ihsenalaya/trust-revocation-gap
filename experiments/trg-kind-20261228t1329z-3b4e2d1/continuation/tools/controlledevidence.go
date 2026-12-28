package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	trgtrace "github.com/ihsenalaya/trust-revocation-gap/operator/internal/trgtrace"
	"io"
	"net/http"
	"net/url"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	corev1 "k8s.io/api/core/v1"
	apitypes "k8s.io/apimachinery/pkg/types"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// ConfigMapControlledEvidenceConfig is the production ControlledEvidenceConfig:
// reads baseURL and trustedPublicKeyB64 from a well-known ConfigMap, the
// same ConfigMap-backed-configuration pattern as
// ConfigMapRevocationRegistry/ConfigMapBuilderAllowlist (configmap_registry.go),
// so this evidence source's address and pinned key can be rotated without
// touching operator code or any ArtifactTrustAssessment spec.
type ConfigMapControlledEvidenceConfig struct {
	Client        client.Client
	ConfigMapName string
	Namespace     string
}

func (c ConfigMapControlledEvidenceConfig) Resolve(ctx context.Context) (string, string, error) {
	var cm corev1.ConfigMap
	key := apitypes.NamespacedName{Name: c.ConfigMapName, Namespace: c.Namespace}
	if err := c.Client.Get(ctx, key, &cm); err != nil {
		return "", "", err
	}
	return cm.Data["baseURL"], cm.Data["trustedPublicKeyB64"], nil
}

// ControlledEvidenceConfig resolves the evidence source's real address and
// pinned public key at call time, mirroring the ConfigMap*Registry pattern
// used by Revocation/Provenance/SBOM (configmap_registry.go) rather than
// being fixed once at buildCollector() construction time, which lacks a
// context.Context to read a ConfigMap with.
type ControlledEvidenceConfig interface {
	Resolve(ctx context.Context) (baseURL string, trustedPublicKeyB64 string, err error)
}

// ControlledEvidenceCollector queries the controlled
// signed evidence source (scripts/phase10/evidence_source.py) over real
// HTTP and independently verifies its real Ed25519 signature before
// trusting anything it returns. It exists because every other evidence
// source this project measures is either a real internet-scale
// retrospective dataset (Rekor/Fulcio, NVD/OSV/GHSA) with no live fault
// this operator can trigger, or a ConfigMap-backed synthetic trigger with
// no real network evidence source behind it. This collector, paired with
// that service, is a real network-retrieved, cryptographically verified,
// monotonically versioned evidence source a single experiment can drive
// end to end: the same real HTTP POST to /admin/revoke is both t0 and the
// event this collector observes over the network on its very next fetch.
//
// Verification does not re-derive the JSON canonicalization the server
// signed (a cross-language JSON re-serialization match is fragile - number
// formatting and key ordering can legitimately differ between Python's and
// Go's encoders). Instead it verifies the signature over the exact
// transmitted payload bytes (PayloadB64), then separately, non-
// cryptographically, sanity-checks that those bytes decode to the
// Statement being presented - the same two-step design as this collector's
// Python counterpart, scripts/phase10/evidence_source.py's
// verify_statement().
type ControlledEvidenceCollector struct {
	Client HTTPDoer
	// Config resolves the evidence source's real address and pinned
	// Ed25519 public key on every call (see ControlledEvidenceConfig) -
	// deliberately not fetched from the server's own /pubkey endpoint at
	// verification time, so a compromised or spoofed server cannot simply
	// present its own key alongside its own signature and have both
	// accepted; the pin is read once, from an independent source (a
	// ConfigMap an admin/experiment controls), the same root-of-trust-
	// pinning principle real verifiers (cosign's own root CA pinning) use.
	Config ControlledEvidenceConfig
}

func (ControlledEvidenceCollector) Type() trustv1alpha1.SourceType {
	return trustv1alpha1.SourceTypeControlledEvidence
}

type signedStatementResponse struct {
	Statement struct {
		Subject  string `json:"subject"`
		Status   string `json:"status"`
		Version  int64  `json:"version"`
		IssuedAt string `json:"issued_at"`
		Reason   string `json:"reason"`
	} `json:"statement"`
	PayloadB64    string `json:"payload_b64"`
	SignatureB64  string `json:"signature_b64"`
	SigningKeyB64 string `json:"signing_key_b64"`
	PayloadSHA256 string `json:"payload_sha256"`
}

// verify performs the real, independent Ed25519 verification described in
// this collector's doc comment. Returns an error naming exactly which
// check failed, since "verification failed" alone is not enough to debug a
// real experiment.
func (c ControlledEvidenceCollector) verify(resp signedStatementResponse, trustedPublicKeyB64 string) error {
	if resp.SigningKeyB64 != trustedPublicKeyB64 {
		return fmt.Errorf("controlled evidence: signing key %q does not match pinned trusted key (real key-substitution defense, not a formatting check)", resp.SigningKeyB64)
	}
	pubRaw, err := base64.StdEncoding.DecodeString(resp.SigningKeyB64)
	if err != nil {
		return fmt.Errorf("controlled evidence: signing_key_b64 not valid base64: %w", err)
	}
	if len(pubRaw) != ed25519.PublicKeySize {
		return fmt.Errorf("controlled evidence: signing key has %d bytes, want %d (Ed25519 public key)", len(pubRaw), ed25519.PublicKeySize)
	}
	payload, err := base64.StdEncoding.DecodeString(resp.PayloadB64)
	if err != nil {
		return fmt.Errorf("controlled evidence: payload_b64 not valid base64: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(resp.SignatureB64)
	if err != nil {
		return fmt.Errorf("controlled evidence: signature_b64 not valid base64: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), payload, sig) {
		return fmt.Errorf("controlled evidence: Ed25519 signature does not verify over the transmitted payload - real cryptographic failure, not a parsing issue")
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != resp.PayloadSHA256 {
		return fmt.Errorf("controlled evidence: payload_sha256 field does not match the actual sha256 of payload_b64")
	}
	// Independent, non-cryptographic sanity check: the payload bytes that
	// were actually signed must decode to the same statement being shown.
	var decoded struct {
		Subject  string `json:"subject"`
		Status   string `json:"status"`
		Version  int64  `json:"version"`
		IssuedAt string `json:"issued_at"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return fmt.Errorf("controlled evidence: signed payload is not valid JSON: %w", err)
	}
	if decoded != resp.Statement {
		return fmt.Errorf("controlled evidence: the signed payload's content does not match the presented statement (possible tamper: %+v vs signed %+v)", resp.Statement, decoded)
	}
	return nil
}

func (c ControlledEvidenceCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	if c.Config == nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("Config not configured")}
	}
	baseURL, trustedPublicKeyB64, err := c.Config.Resolve(ctx)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("resolving config: %w", err)}
	}
	if baseURL == "" {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("baseURL not configured")}
	}
	if trustedPublicKeyB64 == "" {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("trustedPublicKeyB64 not configured - refusing to verify against an unpinned key")}
	}

	reqURL := fmt.Sprintf("%s/evidence/%s", baseURL, url.PathEscape(artifactRef))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: err}
	}
	if id := trgtrace.Request(ctx); id != "" {
		req.Header.Set("X-TRG-Request-ID", id)
	}
	httpResp, err := c.Client.Do(req)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: err}
	}
	defer httpResp.Body.Close()
	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: err}
	}
	if httpResp.StatusCode != http.StatusOK {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("HTTP %d", httpResp.StatusCode), Stderr: string(body)}
	}

	var resp signedStatementResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: err}
	}
	if err := c.verify(resp, trustedPublicKeyB64); err != nil {
		// A verification failure is real, disclosed collector failure - it
		// must not be silently treated as "no evidence" (which would
		// resolve to Trusted under the never-observed convention) nor
		// silently treated as Revoked (fabricating a verdict this
		// collector has no cryptographic basis for). It is a fetch error,
		// exactly like a network failure, and (I) input-integrity
		// (model/FORMAL_MODEL.md §2.4) governs it identically.
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: err}
	}

	now := time.Now()
	switch resp.Statement.Status {
	case "revoked":
		return trust.Evidence{Verdict: trust.Revoked, Timestamp: now}, nil
	case "trusted":
		return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
	default:
		return trust.Evidence{}, &CollectorError{Source: "controlled-evidence", Cause: fmt.Errorf("unrecognized statement status %q", resp.Statement.Status)}
	}
}
