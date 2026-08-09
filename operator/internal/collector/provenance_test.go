package collector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

type fakeBuilderAllowlist struct {
	allowed map[string]bool
}

func (f *fakeBuilderAllowlist) IsAllowed(_ context.Context, builderID string) (bool, error) {
	return f.allowed[builderID], nil
}

func fakeDSSEEnvelope(builderID string, useRunDetails bool) []byte {
	var predicate map[string]any
	if useRunDetails {
		predicate = map[string]any{"runDetails": map[string]any{"builder": map[string]any{"id": builderID}}}
	} else {
		predicate = map[string]any{"builder": map[string]any{"id": builderID}}
	}
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate":     predicate,
	}
	payload, _ := json.Marshal(stmt)
	envelope := []map[string]string{{
		"payloadType": "application/vnd.in-toto+json",
		"payload":     base64.StdEncoding.EncodeToString(payload),
	}}
	out, _ := json.Marshal(envelope)
	return out
}

func TestProvenanceCollector_BuilderAllowed(t *testing.T) {
	r := &fakeRunner{stdout: fakeDSSEEnvelope("https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main", false)}
	allowlist := &fakeBuilderAllowlist{allowed: map[string]bool{"https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main": true}}
	c := ProvenanceCollector{Runner: r, AllowedBuilders: allowlist}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted for an allowed builder, got %s", ev.Verdict)
	}
}

func TestProvenanceCollector_BuilderRemovedFromAllowlist(t *testing.T) {
	r := &fakeRunner{stdout: fakeDSSEEnvelope("https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main", false)}
	allowlist := &fakeBuilderAllowlist{allowed: map[string]bool{}} // empty: builder not (or no longer) allowed
	c := ProvenanceCollector{Runner: r, AllowedBuilders: allowlist}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Revoked {
		t.Fatalf("expected Revoked for a builder not on the allow-list (F07), got %s", ev.Verdict)
	}
}

func TestProvenanceCollector_SLSAv1RunDetailsShape(t *testing.T) {
	r := &fakeRunner{stdout: fakeDSSEEnvelope("https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main", true)}
	allowlist := &fakeBuilderAllowlist{allowed: map[string]bool{"https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main": true}}
	c := ProvenanceCollector{Runner: r, AllowedBuilders: allowlist}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted for an allowed builder under the SLSA v1 runDetails.builder.id shape, got %s", ev.Verdict)
	}
}

func TestProvenanceCollector_NoAllowlistConfiguredIsBackwardCompatible(t *testing.T) {
	r := &fakeRunner{stdout: fakeDSSEEnvelope("https://github.com/org/repo/.github/workflows/build.yml@refs/heads/main", false)}
	c := ProvenanceCollector{Runner: r} // AllowedBuilders left nil
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted (presence-only check) when no allow-list is configured, got %s", ev.Verdict)
	}
}

func TestProvenanceCollector_UnparseableBuilderIsDegraded(t *testing.T) {
	r := &fakeRunner{stdout: []byte(`[{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString([]byte(`{"predicate":{}}`)) + `"}]`)}
	allowlist := &fakeBuilderAllowlist{allowed: map[string]bool{}}
	c := ProvenanceCollector{Runner: r, AllowedBuilders: allowlist}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Degraded {
		t.Fatalf("expected Degraded when a verified attestation has no extractable builder.id, got %s", ev.Verdict)
	}
}
