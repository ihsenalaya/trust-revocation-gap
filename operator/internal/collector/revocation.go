package collector

import (
	"context"
	"encoding/json"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// RevocationRegistry answers whether a signer/builder identity has been
// explicitly revoked. This models the A2 threat (identity/provenance
// compromise after deployment) and is exactly what the fault bench flips
// for F05 (signer revoked), F06 (workflow identity revoked), and F07
// (builder removed from allow-list): there is no public "is this Sigstore
// identity revoked" API today, so revocation is, correctly, a policy-plane
// fact an operator maintains (an admin's allow-list), not an external feed.
type RevocationRegistry interface {
	IsRevoked(ctx context.Context, identity string) (bool, error)
}

// RevocationCollector re-derives the signer identity from a fresh cosign
// verification and checks it against the RevocationRegistry. It is a
// separate collector from SignatureCollector, deliberately, because the
// state it can produce (REVOKED) carries different information than a
// verify failure would (UNTRUSTED): REVOKED means "this identity was once
// good and has been explicitly withdrawn", which SignatureCollector alone
// cannot distinguish from "never was signed" once the underlying cosign
// verify simply starts failing (see signature.go's doc comment).
type RevocationCollector struct {
	Runner   CommandRunner
	Registry RevocationRegistry
}

func (RevocationCollector) Type() trustv1alpha1.SourceType { return trustv1alpha1.SourceTypeRevocation }

type cosignIdentityOutput struct {
	Optional struct {
		Subject string `json:"Subject"`
		Issuer  string `json:"Issuer"`
	} `json:"optional"`
}

func extractCosignIdentity(ctx context.Context, runner CommandRunner, artifactRef string) (identity string, found bool, err error) {
	stdout, stderr, runErr := runner.Run(ctx, "cosign", "verify", "--output", "json",
		"--certificate-identity-regexp", ".*", "--certificate-oidc-issuer-regexp", ".*", artifactRef)
	if runErr != nil {
		if looksLikeNoSignatureFound(stderr) {
			return "", false, nil
		}
		return "", false, &CollectorError{Source: "revocation", Cause: runErr, Stderr: string(stderr)}
	}
	var entries []cosignIdentityOutput
	if jsonErr := json.Unmarshal(stdout, &entries); jsonErr != nil {
		dec := json.NewDecoder(bytesReader(stdout))
		for {
			var o cosignIdentityOutput
			if decErr := dec.Decode(&o); decErr != nil {
				break
			}
			entries = append(entries, o)
		}
	}
	if len(entries) == 0 || entries[0].Optional.Subject == "" {
		return "", false, nil
	}
	return entries[0].Optional.Subject, true, nil
}

func (c RevocationCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	identity, found, err := extractCosignIdentity(ctx, c.Runner, artifactRef)
	now := time.Now()
	if err != nil {
		return trust.Evidence{}, err
	}
	if !found {
		// No identity to check against the registry is not the same claim
		// as "revoked" — it means SignatureCollector's own UNTRUSTED
		// already covers the "never signed" case. Revocation has nothing
		// to add here, so it defers upward rather than asserting a verdict
		// it has no basis for: TRUSTED lets ⊓ (Meet) be decided by the
		// other sources, matching the never-observed convention's spirit
		// without literally being "never observed" (this collector DID
		// run; it just found nothing to revoke).
		return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
	}

	revoked, err := c.Registry.IsRevoked(ctx, identity)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "revocation", Cause: err}
	}
	if revoked {
		return trust.Evidence{Verdict: trust.Revoked, Timestamp: now}, nil
	}
	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}
