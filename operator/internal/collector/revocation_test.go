package collector

import (
	"context"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

type fakeRegistry struct {
	revoked map[string]bool
}

func (f *fakeRegistry) IsRevoked(_ context.Context, identity string) (bool, error) {
	return f.revoked[identity], nil
}

const fakeIdentity = "https://github.com/o/r/.github/workflows/release.yml@refs/heads/main"

func fakeCosignIdentityOutput(identity string) []byte {
	return []byte(`[{"critical":{},"optional":{"Subject":"` + identity + `","Issuer":"https://token.actions.githubusercontent.com"}}]`)
}

func TestRevocationCollector_RevokedIdentity(t *testing.T) {
	r := &fakeRunner{stdout: fakeCosignIdentityOutput(fakeIdentity)}
	reg := &fakeRegistry{revoked: map[string]bool{fakeIdentity: true}}
	c := RevocationCollector{Runner: r, Registry: reg}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Revoked {
		t.Fatalf("expected Revoked for an identity present in the registry, got %s", ev.Verdict)
	}
}

func TestRevocationCollector_NotRevoked(t *testing.T) {
	r := &fakeRunner{stdout: fakeCosignIdentityOutput(fakeIdentity)}
	reg := &fakeRegistry{revoked: map[string]bool{}}
	c := RevocationCollector{Runner: r, Registry: reg}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted for an identity absent from the registry, got %s", ev.Verdict)
	}
}

func TestRevocationCollector_NoIdentityDefersUpward(t *testing.T) {
	r := &fakeRunner{stderr: []byte("Error: no matching signatures:\n"), err: errFake}
	reg := &fakeRegistry{revoked: map[string]bool{}}
	c := RevocationCollector{Runner: r, Registry: reg}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected the no-identity case to defer to other sources via Trusted, got %s", ev.Verdict)
	}
}
