package collector

import (
	"context"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// ProvenanceCollector shells out to `cosign verify-attestation --type
// slsaprovenance` to check for a real, verifiable SLSA/in-toto provenance
// attestation attached to the artifact. Builder allow-listing (A2, F07) is
// applied by the policy engine against the builder identity this collector
// would need to have extracted — v1 records only presence/absence of a
// verifiable attestation; extracting and policy-checking the builder field
// from the attestation payload is left for Phase 3's F07 scenario work and
// is tracked, not silently dropped.
type ProvenanceCollector struct {
	Runner   CommandRunner
	OIDCIssuer string
}

func (ProvenanceCollector) Type() trustv1alpha1.SourceType { return trustv1alpha1.SourceTypeProvenance }

func (c ProvenanceCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	args := []string{"verify-attestation", "--type", "slsaprovenance", "--certificate-identity-regexp", ".*"}
	if c.OIDCIssuer != "" {
		args = append(args, "--certificate-oidc-issuer", c.OIDCIssuer)
	} else {
		args = append(args, "--certificate-oidc-issuer-regexp", ".*")
	}
	args = append(args, artifactRef)

	_, stderr, err := c.Runner.Run(ctx, "cosign", args...)
	now := time.Now()

	if err != nil {
		if looksLikeNoSignatureFound(stderr) {
			return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
		}
		return trust.Evidence{}, &CollectorError{Source: "provenance", Cause: err, Stderr: string(stderr)}
	}
	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}
