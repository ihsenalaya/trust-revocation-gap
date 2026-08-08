package collector

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// HTTPDoer is satisfied by *http.Client. Injected so tests can substitute a
// fake transport without a real network call, per the mission's rule that
// fakes are permitted only in unit tests, never in the measurement path.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// TransparencyCollector queries Rekor's real public search API
// (rekor.sigstore.dev, confirmed reachable in CAPABILITIES.md) for log
// entries indexed under the artifact's digest. A non-empty result is
// evidence that a signing/attestation event for this exact digest was
// publicly logged; an empty result is evidence that none was found in the
// transparency log — not proof none exists (Rekor's search-by-hash index is
// eventually consistent, which is exactly the Δ_prop this project measures
// in Phase 2).
type TransparencyCollector struct {
	Client  HTTPDoer
	BaseURL string // defaults to https://rekor.sigstore.dev if empty
}

func (TransparencyCollector) Type() trustv1alpha1.SourceType {
	return trustv1alpha1.SourceTypeTransparency
}

func (c TransparencyCollector) baseURL() string {
	if c.BaseURL != "" {
		return c.BaseURL
	}
	return "https://rekor.sigstore.dev"
}

// digestFromRef extracts the sha256 hex digest from a "repo@sha256:..." ref.
// ArtifactTrustAssessmentSpec.ArtifactRef is validated by CRD OpenAPI schema
// to have this shape (see api/v1alpha1 Pattern validation).
func digestFromRef(ref string) (string, error) {
	i := strings.LastIndex(ref, "@sha256:")
	if i == -1 {
		return "", fmt.Errorf("artifact ref %q is not digest-pinned (expected @sha256:<hex>)", ref)
	}
	digest := ref[i+len("@sha256:"):]
	if len(digest) != sha256.Size*2 {
		return "", fmt.Errorf("artifact ref %q has a malformed sha256 digest", ref)
	}
	return digest, nil
}

type rekorSearchRequest struct {
	Hash string `json:"hash"`
}

func (c TransparencyCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	digest, err := digestFromRef(artifactRef)
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: err}
	}

	body, err := json.Marshal(rekorSearchRequest{Hash: "sha256:" + digest})
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/api/v1/index/retrieve", strings.NewReader(string(body)))
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: err}
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.Client.Do(req)
	now := time.Now()
	if err != nil {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: fmt.Errorf("unexpected status %d", resp.StatusCode)}
	}

	var uuids []string
	if err := json.NewDecoder(resp.Body).Decode(&uuids); err != nil {
		return trust.Evidence{}, &CollectorError{Source: "transparency", Cause: err}
	}

	if len(uuids) == 0 {
		return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
	}
	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}
