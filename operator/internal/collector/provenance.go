package collector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// BuilderAllowlist answers whether a SLSA builder identity is currently
// authorized. Modeled the same way as RevocationRegistry (a policy-plane
// fact an operator maintains, not an external feed — no public "is this
// builder still allowed" API exists), because F07 ("builder removed from
// allow-list") is exactly this: an admin's allow-list shrinking after
// deployment.
type BuilderAllowlist interface {
	IsAllowed(ctx context.Context, builderID string) (bool, error)
}

// ProvenanceCollector shells out to `cosign verify-attestation --type
// slsaprovenance`, and — when AllowedBuilders is configured — extracts the
// real builder identity from the verified in-toto/SLSA predicate and
// checks it against the allow-list.
type ProvenanceCollector struct {
	Runner          CommandRunner
	OIDCIssuer      string
	AllowedBuilders BuilderAllowlist // nil: skip the builder-allowlist check, report presence/validity only (backward compatible).
}

func (ProvenanceCollector) Type() trustv1alpha1.SourceType { return trustv1alpha1.SourceTypeProvenance }

// dsseEnvelope is the shape cosign's `verify-attestation --output json`
// emits: one DSSE envelope per verified attestation, payload being the
// base64-encoded in-toto Statement.
type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
}

// inTotoStatement covers both SLSA v0.2 (predicate.builder.id) and SLSA
// v1.0 (predicate.runDetails.builder.id) predicate shapes, since cosign
// verifies attestations of either provenance version under the same
// `--type slsaprovenance` flag and this project does not control which
// version a given real build pipeline emits.
type inTotoStatement struct {
	PredicateType string `json:"predicateType"`
	Predicate     struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	} `json:"predicate"`
}

func extractBuilderID(stdout []byte) (builderID string, found bool) {
	var envelopes []dsseEnvelope
	if err := json.Unmarshal(stdout, &envelopes); err != nil {
		// cosign has, across versions, emitted either a JSON array or
		// newline-delimited JSON objects for multi-attestation output
		// (same inconsistency noted in signature.go) — fall back to NDJSON.
		dec := json.NewDecoder(bytesReader(stdout))
		for {
			var e dsseEnvelope
			if decErr := dec.Decode(&e); decErr != nil {
				break
			}
			envelopes = append(envelopes, e)
		}
	}
	for _, e := range envelopes {
		payload, err := base64.StdEncoding.DecodeString(e.Payload)
		if err != nil {
			continue
		}
		var stmt inTotoStatement
		if err := json.Unmarshal(payload, &stmt); err != nil {
			continue
		}
		if stmt.Predicate.Builder.ID != "" {
			return stmt.Predicate.Builder.ID, true
		}
		if stmt.Predicate.RunDetails.Builder.ID != "" {
			return stmt.Predicate.RunDetails.Builder.ID, true
		}
	}
	return "", false
}

// slsaPredicateTypes are tried in order. A real, live test against
// cgr.dev/chainguard/static found cosign's bare `slsaprovenance` shorthand
// does NOT match a real SLSA v1.0 attestation (predicateType
// "https://slsa.dev/provenance/v1") — only the explicit `slsaprovenance1`
// flag does; `slsaprovenance02` is kept as a fallback for pipelines still
// on the older v0.2 predicate. This collector has no way to know in
// advance which version a given real build pipeline emitted, so it tries
// both real, current SLSA predicate types rather than picking one.
var slsaPredicateTypes = []string{"slsaprovenance1", "slsaprovenance02"}

func (c ProvenanceCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	var stdout, stderr []byte
	var err error
	matched := false
	for _, predType := range slsaPredicateTypes {
		args := []string{"verify-attestation", "--type", predType, "--certificate-identity-regexp", ".*", "--output", "json"}
		if c.OIDCIssuer != "" {
			args = append(args, "--certificate-oidc-issuer", c.OIDCIssuer)
		} else {
			args = append(args, "--certificate-oidc-issuer-regexp", ".*")
		}
		args = append(args, artifactRef)

		stdout, stderr, err = c.Runner.Run(ctx, "cosign", args...)
		if err == nil {
			matched = true
			break
		}
		if !looksLikeNoSignatureFound(stderr) {
			// A transport/auth error is not a "try the next type" case —
			// surface it immediately rather than masking it as "no
			// attestation of any known type".
			return trust.Evidence{}, &CollectorError{Source: "provenance", Cause: err, Stderr: string(stderr)}
		}
	}
	now := time.Now()

	if !matched {
		return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
	}

	if c.AllowedBuilders == nil {
		return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
	}

	builderID, found := extractBuilderID(stdout)
	if !found {
		// A verified attestation exists but this collector could not find
		// a builder.id field in it (e.g. an unrecognized predicate shape).
		// That is a real parsing gap, not grounds to assert either
		// TRUSTED or REVOKED about a builder identity that was never
		// actually read — DEGRADED reflects "verified, but the allow-list
		// check could not be completed", distinct from both outcomes.
		return trust.Evidence{Verdict: trust.Degraded, Timestamp: now}, nil
	}

	allowed, err := c.AllowedBuilders.IsAllowed(ctx, builderID)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "provenance(builder-allowlist)", Cause: err}
	}
	if !allowed {
		// Mirrors RevocationCollector's convention: the registry is the
		// single source of truth for "currently authorized", not a
		// history of whether this exact builder was valid before — same
		// reasoning as F05/F06, applied to F07.
		return trust.Evidence{Verdict: trust.Revoked, Timestamp: now}, nil
	}
	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}
