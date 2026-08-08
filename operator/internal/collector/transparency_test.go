package collector

import (
	"context"
	"testing"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

func TestTransparencyCollector_EntriesFound(t *testing.T) {
	d := &fakeHTTPDoer{status: 200, body: `["24296fb24b8ad77a1234"]`}
	c := TransparencyCollector{Client: d}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Trusted {
		t.Fatalf("expected Trusted when Rekor returns entries, got %s", ev.Verdict)
	}
}

func TestTransparencyCollector_NoEntries(t *testing.T) {
	d := &fakeHTTPDoer{status: 200, body: `[]`}
	c := TransparencyCollector{Client: d}
	ev, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ev.Verdict != trust.Untrusted {
		t.Fatalf("expected Untrusted for a real empty search result, got %s", ev.Verdict)
	}
}

func TestTransparencyCollector_NonDigestRefIsAConfigError(t *testing.T) {
	c := TransparencyCollector{Client: &fakeHTTPDoer{}}
	_, err := c.Collect(context.Background(), "ghcr.io/o/r:latest")
	if err == nil {
		t.Fatalf("expected an error for a non-digest-pinned ref")
	}
}

func TestTransparencyCollector_ServerErrorIsNotEvidence(t *testing.T) {
	d := &fakeHTTPDoer{status: 503, body: "upstream unavailable"}
	c := TransparencyCollector{Client: d}
	_, err := c.Collect(context.Background(), "ghcr.io/o/r@sha256:"+fakeDigest)
	if err == nil {
		t.Fatalf("expected a 503 to be surfaced as an error, not turned into Untrusted evidence")
	}
}
