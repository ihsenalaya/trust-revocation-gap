package collector

import (
	"context"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

type fakeForbiddenPackages struct {
	forbidden map[string]bool
}

func (f *fakeForbiddenPackages) IsForbidden(_ context.Context, pkg Package) (bool, error) {
	return f.forbidden[pkg.Name], nil
}

func TestSBOMCollector_ForbiddenDependencyIsUntrusted(t *testing.T) {
	r := &fakeRunner{stdout: []byte(fakeSyftOutput)} // catalogs "lodash" npm package
	registry := &fakeForbiddenPackages{forbidden: map[string]bool{"lodash": true}}
	c := SBOMCollector{Runner: r, ForbiddenPackages: registry}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Untrusted {
		t.Fatalf("expected Untrusted for a forbidden dependency (F10), got %s", ev.Verdict)
	}
}

func TestSBOMCollector_NoForbiddenDependencyIsTrusted(t *testing.T) {
	r := &fakeRunner{stdout: []byte(fakeSyftOutput)}
	registry := &fakeForbiddenPackages{forbidden: map[string]bool{}}
	c := SBOMCollector{Runner: r, ForbiddenPackages: registry}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted when no cataloged package is forbidden, got %s", ev.Verdict)
	}
}

func TestSBOMCollector_NoRegistryConfiguredIsBackwardCompatible(t *testing.T) {
	r := &fakeRunner{stdout: []byte(fakeSyftOutput)}
	c := SBOMCollector{Runner: r} // ForbiddenPackages left nil
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted (presence-only check) when no forbidden-package registry is configured, got %s", ev.Verdict)
	}
}
