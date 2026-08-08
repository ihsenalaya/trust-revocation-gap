package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

func TestSignatureCollector_VerifiedSignature(t *testing.T) {
	r := &fakeRunner{stdout: []byte(`[{"critical":{},"optional":{"Subject":"https://github.com/o/r/.github/workflows/release.yml@refs/heads/main","Issuer":"https://token.actions.githubusercontent.com"}}]`)}
	c := SignatureCollector{Runner: r}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted, got %s", ev.Verdict)
	}
}

func TestSignatureCollector_NoSignatureFound(t *testing.T) {
	r := &fakeRunner{stderr: []byte("Error: no matching signatures:\n"), err: errors.New("exit status 1")}
	c := SignatureCollector{Runner: r}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Untrusted {
		t.Fatalf("expected Untrusted for a real 'no signature' result, got %s", ev.Verdict)
	}
}

func TestSignatureCollector_TransportErrorIsNotEvidence(t *testing.T) {
	r := &fakeRunner{stderr: []byte("dial tcp: lookup fulcio.sigstore.dev: no such host"), err: errors.New("exit status 1")}
	c := SignatureCollector{Runner: r}
	_, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err == nil {
		t.Fatalf("expected a transport error to be surfaced as an error, not silently turned into evidence")
	}
}

const fakeDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
