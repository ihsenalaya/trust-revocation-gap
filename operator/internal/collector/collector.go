// Package collector implements the evidence collectors named in the
// mission brief's Phase 1: signature/identity (cosign/Sigstore),
// transparency (Rekor), provenance (SLSA/in-toto), SBOM, vulnerability
// (OSV first, NVD only if a key is configured — none is in this
// environment, see CAPABILITIES.md), and revocation.
//
// Every collector returns a trust.Evidence with a real timestamp and a
// verdict derived from something actually observed (an exit code, an HTTP
// response, a parsed JSON document) — never a value invented because the
// real check was inconvenient to run. Where a collector cannot complete a
// real check (e.g. a transport error), it returns an error and the caller
// must NOT synthesize evidence from that error (see internal/trust.Source:
// RecordFailure never fabricates evidence).
package collector

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// Collector produces one source's evidence for one artifact reference.
type Collector interface {
	Type() trustv1alpha1.SourceType
	Collect(ctx context.Context, artifactRef string) (trust.Evidence, error)
}

// CommandRunner abstracts process execution so collectors that shell out to
// cosign/syft can be unit-tested without invoking a real binary. In
// production, ExecRunner below runs the real command — this is the one
// place "fake" is permitted, per the mission's rule that mock/stub/fake are
// allowed only in unit tests of the code, never in the measurement path.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// ExecRunner runs real OS commands. This is what production wiring uses.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// CollectorError distinguishes "the check ran and produced a real negative
// result" (which becomes trust.Evidence) from "the check did not run to
// completion" (which must never become evidence — see trust.Source).
type CollectorError struct {
	Source string
	Cause  error
	Stderr string
}

func (e *CollectorError) Error() string {
	return fmt.Sprintf("%s collector: %v: %s", e.Source, e.Cause, e.Stderr)
}

func (e *CollectorError) Unwrap() error { return e.Cause }

// looksLikeNoSignatureFound distinguishes cosign's real "no matching
// signatures" negative result from a transport/auth failure, by matching
// the stable substrings cosign uses for that specific outcome. This is a
// best-effort text match against a CLI's stderr, which is inherently
// version-fragile — that fragility is exactly why any change to the cosign
// version pin should re-check this against real output before trusting it,
// and is logged as a known limitation in LIMITATIONS.md.
func looksLikeNoSignatureFound(stderr []byte) bool {
	s := strings.ToLower(string(stderr))
	return strings.Contains(s, "no matching signatures") ||
		strings.Contains(s, "no signatures found") ||
		strings.Contains(s, "no matching attestations")
}

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// nonEmptyOr returns v if non-empty, else fallback. cosign v3.1.3 requires
// an identity constraint in keyless mode (a behavior change from earlier
// versions, discovered empirically — see FAILURES.md); ".*" preserves the
// permissive "accept any keyless signature" default this project's
// collectors document, rather than omitting the flag and erroring.
func nonEmptyOr(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
