package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// Package is one entry of a generated SBOM, in the minimal shape
// VulnerabilityCollector needs to query OSV.
type Package struct {
	Name      string
	Version   string
	Ecosystem string // OSV ecosystem name, e.g. "npm", "PyPI", "Go", "Debian"
}

// syftPackagesDocument models the subset of syft's `-o syft-json` /
// `packages ... -o json` output this project reads.
type syftPackagesDocument struct {
	Artifacts []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Type    string `json:"type"` // syft package type, e.g. "npm", "python", "go-module", "deb"
	} `json:"artifacts"`
}

// syftTypeToOSVEcosystem maps syft's package-type taxonomy to OSV's
// ecosystem strings. Only the mappings actually exercised by the corpus in
// Phase 2 are populated; an unmapped type is skipped (logged, not guessed)
// rather than silently misreported to OSV as the wrong ecosystem.
var syftTypeToOSVEcosystem = map[string]string{
	"npm":        "npm",
	"python":     "PyPI",
	"go-module":  "Go",
	"deb":        "Debian",
	"rpm":        "Red Hat", // OSV's ecosystem for RPM-based advisories varies by distro; refined in Phase 2 once the corpus's actual distros are known.
	"gem":        "RubyGems",
	"java-archive": "Maven",
	"cargo":      "crates.io",
}

// GenerateSBOM runs the real `syft` binary against the artifact reference
// and returns the package list. It does not fabricate packages on parse
// failure — it returns an error.
func GenerateSBOM(ctx context.Context, runner CommandRunner, artifactRef string) ([]Package, error) {
	stdout, stderr, err := runner.Run(ctx, "syft", artifactRef, "-o", "syft-json")
	if err != nil {
		return nil, &CollectorError{Source: "sbom", Cause: err, Stderr: string(stderr)}
	}
	var doc syftPackagesDocument
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return nil, &CollectorError{Source: "sbom", Cause: fmt.Errorf("parsing syft output: %w", err)}
	}
	pkgs := make([]Package, 0, len(doc.Artifacts))
	for _, a := range doc.Artifacts {
		eco, ok := syftTypeToOSVEcosystem[a.Type]
		if !ok {
			continue // unmapped ecosystem: skipped, not guessed (see map doc comment)
		}
		pkgs = append(pkgs, Package{Name: a.Name, Version: a.Version, Ecosystem: eco})
	}
	return pkgs, nil
}

// ForbiddenPackageRegistry answers whether a named dependency is currently
// disallowed by policy (F10: "new forbidden dependency"). Same policy-plane
// reasoning as RevocationRegistry/BuilderAllowlist — no public "is this
// package forbidden" feed exists; it is whatever an operator's own denylist
// says, and the fault bench drives F10 by editing that denylist live.
type ForbiddenPackageRegistry interface {
	IsForbidden(ctx context.Context, pkg Package) (bool, error)
}

// SBOMCollector's evidence is presence/non-emptiness of a freshly generated
// SBOM, plus — when ForbiddenPackages is configured — a real check of every
// cataloged package against that denylist. Vulnerability content proper is
// a separate concern (VulnerabilityCollector) — conflating "we have an
// SBOM" with "the SBOM shows no vulnerabilities" would hide exactly the
// F11 (stale SBOM) vs F09 (new CVE) distinction the fault bench needs to
// tell apart; a forbidden-dependency policy is a distinct third concern
// from either (F10), checked here because it is a direct property of the
// SBOM's package list, not of vulnerability data.
type SBOMCollector struct {
	Runner            CommandRunner
	ForbiddenPackages ForbiddenPackageRegistry // nil: skip the check (backward compatible).
}

func (SBOMCollector) Type() trustv1alpha1.SourceType { return trustv1alpha1.SourceTypeSBOM }

func (c SBOMCollector) Collect(ctx context.Context, artifactRef string) (trust.Evidence, error) {
	pkgs, err := GenerateSBOM(ctx, c.Runner, artifactRef)
	now := time.Now()
	if err != nil {
		return trust.Evidence{}, err
	}
	if len(pkgs) == 0 {
		// syft ran successfully but found nothing recognizable — a real,
		// meaningful negative result (e.g. a scratch/static-binary image),
		// not a fabricated one.
		return trust.Evidence{Verdict: trust.Degraded, Timestamp: now}, nil
	}

	if c.ForbiddenPackages != nil {
		for _, p := range pkgs {
			forbidden, err := c.ForbiddenPackages.IsForbidden(ctx, p)
			if err != nil {
				return trust.Evidence{}, &CollectorError{Source: "sbom(forbidden-dependency)", Cause: err}
			}
			if forbidden {
				return trust.Evidence{Verdict: trust.Untrusted, Timestamp: now}, nil
			}
		}
	}

	return trust.Evidence{Verdict: trust.Trusted, Timestamp: now}, nil
}
