package collector

import (
	"context"
	"encoding/json"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// SignatureCollector shells out to the real `cosign` binary to verify a
// keyless (Sigstore/Fulcio) signature on the artifact. It does not fabricate
// a verdict when cosign is unavailable or errors for a reason other than
// "no signature found" — that is surfaced as an error, not as evidence.
type SignatureCollector struct {
	Runner CommandRunner
	// CertIdentityRegexp / CertOIDCIssuer configure which signer identities
	// are acceptable, mirroring `cosign verify --certificate-identity-regexp
	// --certificate-oidc-issuer`. Left empty means "accept any keyless
	// signature that verifies", which is intentionally permissive for a
	// Phase 1 smoke test — Phase 2/3 policy configuration tightens this.
	CertIdentityRegexp string
	CertOIDCIssuer     string
}

func (SignatureCollector) Type() trustv1alpha1.SourceType { return trustv1alpha1.SourceTypeSignature }

// cosignVerifyOutput models the subset of `cosign verify --output json`
// fields this collector reads. cosign emits one JSON object per verified
// signature on stdout.
type cosignVerifyOutput struct {
	Optional map[string]any `json:"optional"`
}

func (c SignatureCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	args := []string{"verify", "--output", "json"}
	args = append(args, "--certificate-identity-regexp", nonEmptyOr(c.CertIdentityRegexp, ".*"))
	if c.CertOIDCIssuer != "" {
		args = append(args, "--certificate-oidc-issuer", c.CertOIDCIssuer)
	} else {
		args = append(args, "--certificate-oidc-issuer-regexp", ".*")
	}
	args = append(args, artifactRef)

	stdout, stderr, err := c.Runner.Run(ctx, "cosign", args...)
	now := time.Now()

	if err != nil {
		// cosign exits non-zero both for "no signature found" (a real,
		// meaningful negative result) and for transport/auth errors (not a
		// meaningful result). We only treat the former as evidence.
		if looksLikeNoSignatureFound(stderr) {
			return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
		}
		return trust.Evidence{}, &CollectorError{Source: "signature", Cause: err, Stderr: string(stderr)}
	}

	var entries []cosignVerifyOutput
	if jsonErr := json.Unmarshal(stdout, &entries); jsonErr != nil {
		// cosign sometimes emits newline-delimited JSON objects rather than
		// a JSON array depending on version; fall back to that shape.
		entries = parseNDJSON(stdout)
	}
	if len(entries) == 0 {
		return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
	}
	// A verified keyless signature under the configured identity policy is
	// evidence of TRUSTED for this source. Revocation of the signer's cert
	// after the fact is handled by RevocationCollector, which is a
	// deliberately separate concern (model/FORMAL_MODEL.md treats a signer
	// revocation as producing REVOKED via a distinct, explicit signal, not
	// by re-deriving it from a fresh cosign verify — a fresh verify would
	// simply start failing outright and collapse to UNTRUSTED, losing the
	// "explicitly revoked, was previously valid" distinction the REVOKED
	// state exists to preserve).
	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}

func parseNDJSON(b []byte) []cosignVerifyOutput {
	var out []cosignVerifyOutput
	dec := json.NewDecoder(bytesReader(b))
	for {
		var o cosignVerifyOutput
		if err := dec.Decode(&o); err != nil {
			break
		}
		out = append(out, o)
	}
	return out
}
