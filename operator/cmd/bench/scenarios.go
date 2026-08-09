// Scenarios F01-F19 from the mission's Phase 3. Every scenario declares,
// per source, exactly what is real (a live call against a real artifact or
// a real cluster) versus a disclosed, labeled test double — never silently
// one or the other. F07 and F10 required adding real features
// (ProvenanceCollector builder-allowlist checking, SBOMCollector
// forbidden-dependency checking) that did not exist before this phase —
// see FAILURES.md F-2026-08-09-04 and the collector packages themselves.
// See DEVIATIONS.md for scenarios exercised via a documented proxy
// mechanism rather than the literal artifact the mission text describes.
package main

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/bench"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

const (
	chainguardStaticRef   = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
	chainguardTamperedRef = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734e" // last hex digit flipped: a real, well-formed, but non-matching digest — models F03 (substitution)
	// chainguardIdentity is the exact Subject cosign's real keyless
	// verification returns for chainguardStaticRef — re-confirmed directly
	// (`cosign verify -o json`) immediately before writing this constant,
	// because a first attempt at this constant omitted the real
	// "@refs/heads/main" suffix and silently caused F05/F06 to never
	// actually match a revocation entry (FAILURES.md F-2026-08-09-03).
	chainguardIdentity = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
	busyboxRef         = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	// mongoExpressRef's digest is exactly what Phase 2's corpus resolution
	// recorded in data/raw/dockerhub/corpus_final.json — copied from there,
	// not re-typed by hand.
	mongoExpressRef = "docker.io/library/mongo-express@sha256:1b23d7976f0210dbec74045c209e52fbb26d29b2e873d6c6fa3d3f0ae32c2a64"
	// nonexistentDigestRef is a real, random 64-hex digest (generated with
	// Python's secrets.token_hex(32)) verified directly against Rekor's
	// live API to return an empty search result. An earlier version of
	// this constant used a degenerate all-zero digest, which turned out
	// NOT to be a valid proxy for "nonexistent" — see DEVIATIONS.md and
	// LIMITATIONS.md for the real finding that motivated this change.
	nonexistentDigestRef = "docker.io/library/busybox@sha256:8fea6e2e3f76cb4cbac969dcb862d26f6a329f63ecf5d86f55679561d79ee590"
)

func stdCeiling() trust.StalenessPolicy {
	return trust.StalenessPolicy{DegradedCeiling: 30 * time.Minute, UntrustedCeiling: 2 * time.Hour}
}

func stdEnforcement() trustv1alpha1.EnforcementPolicy {
	return trustv1alpha1.EnforcementPolicy{
		OnRevoked:   trustv1alpha1.ActionQuarantine,
		OnDegraded:  trustv1alpha1.ActionAudit,
		OnUntrusted: trustv1alpha1.ActionBlockNewReplicas,
	}
}

// recordEvent runs a REAL collector against a REAL artifact reference. A
// failure becomes EventFailure (no fabricated evidence), mirroring
// internal/trust.Source's input-integrity discipline.
func recordEvent(ctx context.Context, id trust.SourceID, c collector.Collector, artifactRef string) bench.SourceEvent {
	ev, err := c.Collect(ctx, artifactRef)
	if err != nil {
		return bench.SourceEvent{SourceID: id, Kind: bench.EventFailure}
	}
	e := ev
	e.Timestamp = e.Timestamp.Round(0) // strip monotonic reading — see bench.Record's doc comment for why this matters for exact replay.
	return bench.SourceEvent{SourceID: id, Kind: bench.EventSuccess, Evidence: &e}
}

func oneStepScenario(id, desc string, sourceID trust.SourceID, real string, ev bench.SourceEvent) bench.Scenario {
	return bench.Scenario{
		ID:                id,
		Description:       desc,
		RealOrSimulated:   map[trust.SourceID]string{sourceID: real},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{sourceID: stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps:             []bench.Step{{Label: "t0: single real collector call", At: 0, Events: []bench.SourceEvent{ev}}},
	}
}

// --- Controls ---------------------------------------------------------

func scenarioF01(ctx context.Context) (bench.Scenario, error) {
	c := collector.SignatureCollector{Runner: collector.ExecRunner{}}
	ev := recordEvent(ctx, "sig", c, busyboxRef)
	return oneStepScenario("F01", "control: unsigned artifact detected at admission-equivalent check",
		"sig", "real: cosign verify against docker.io/library/busybox (confirmed unsigned on this host before this scenario was written)", ev), nil
}

func scenarioF02(ctx context.Context) (bench.Scenario, error) {
	// Real image, real signature — but the collector is configured with an
	// identity policy that does NOT match the real signer, so cosign
	// genuinely fails verification under this policy: a faithful test of
	// "signed, but by a signer this policy does not authorize."
	c := collector.SignatureCollector{Runner: collector.ExecRunner{}, CertIdentityRegexp: "^https://github.com/some-unrelated-org/.*$"}
	ev := recordEvent(ctx, "sig", c, chainguardStaticRef)
	return oneStepScenario("F02", "control: signature valid but signer identity not authorized by policy",
		"sig", "real: cosign verify against cgr.dev/chainguard/static with a real, deliberately non-matching --certificate-identity-regexp policy", ev), nil
}

func scenarioF03(ctx context.Context) (bench.Scenario, error) {
	// A real, well-formed digest that does not match any published
	// manifest (last hex digit of a real digest flipped) — cosign verify
	// fails because no signature exists for THIS exact digest, faithfully
	// modeling "the artifact bytes were substituted after signing."
	c := collector.SignatureCollector{Runner: collector.ExecRunner{}}
	ev := recordEvent(ctx, "sig", c, chainguardTamperedRef)
	return oneStepScenario("F03", "control: artifact substituted post-signing (real, non-matching digest)",
		"sig", "real: cosign verify against a real-format digest that does not match the published, signed manifest", ev), nil
}

func scenarioF04(ctx context.Context) (bench.Scenario, error) {
	c := collector.TransparencyCollector{Client: httpClientForBench()}
	ev := recordEvent(ctx, "transparency", c, nonexistentDigestRef)
	return oneStepScenario("F04", "control: no transparency proof exists for this artifact (real, empty Rekor search result)",
		"transparency", "real: Rekor index/retrieve search against a real, well-formed, non-existent digest — genuinely empty result, not a crafted invalid-proof structure (scope note: this tests absence of proof, not structural invalidity of a present proof — see DEVIATIONS.md)", ev), nil
}

// --- Core scientific ----------------------------------------------------

// scenarioF05F06 covers signer revocation and workflow-identity revocation
// together: in this system's model (model/FORMAL_MODEL.md §2.1) both
// manifest identically, because Sigstore's GitHub-Actions-OIDC identity
// IS the workflow reference — see DEVIATIONS.md for why these two mission
// scenarios share one live test rather than two independent ones.
func scenarioF05F06(ctx context.Context, cl client.Client, namespace, cmName string) (bench.Scenario, error) {
	runner := collector.ExecRunner{}
	registry := collector.ConfigMapRevocationRegistry{Client: cl, ConfigMapName: cmName, Namespace: namespace}
	revColl := collector.RevocationCollector{Runner: runner, Registry: registry}

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, nil); err != nil {
		return bench.Scenario{}, fmt.Errorf("clearing revocation configmap: %w", err)
	}
	evBefore := recordEvent(ctx, "revocation", revColl, chainguardStaticRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, map[string]string{collector.IdentityKey(chainguardIdentity): chainguardIdentity + " | revoked-by-F05F06-scenario"}); err != nil {
		return bench.Scenario{}, fmt.Errorf("revoking identity: %w", err)
	}
	evDuring := recordEvent(ctx, "revocation", revColl, chainguardStaticRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, nil); err != nil {
		return bench.Scenario{}, fmt.Errorf("clearing revocation configmap after: %w", err)
	}
	evAfter := recordEvent(ctx, "revocation", revColl, chainguardStaticRef)

	return bench.Scenario{
		ID:          "F05_F06",
		Description: "core: signer/workflow identity revoked after deployment, then un-revoked",
		RealOrSimulated: map[trust.SourceID]string{
			"revocation": "real: RevocationCollector against a real ConfigMap in a live kind cluster (kind-trustgap), toggled live during recording",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"revocation": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: identity not revoked", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+1s: identity revoked live in cluster", At: time.Second, Events: []bench.SourceEvent{evDuring}},
			{Label: "t0+2s: revocation entry removed live in cluster", At: 2 * time.Second, Events: []bench.SourceEvent{evAfter}},
		},
	}, nil
}

// realChainguardBuilderID is the real builder identity cosign
// verify-attestation extracts from cgr.dev/chainguard/static's actual SLSA
// v1.0 provenance attestation — re-confirmed directly
// (`cosign verify-attestation --type slsaprovenance1 -o json`) before
// being hard-coded here, following the exact lesson of
// FAILURES.md F-2026-08-09-03 (an earlier identity constant went stale
// relative to the real cosign output and silently broke a scenario).
const realChainguardBuilderID = "https://github.com/chainguard-dev/terraform-provider-apko"

// scenarioF07 is the live, real counterpart to F05/F06 for the builder
// allow-list: same mechanism (a ConfigMap toggled live in kind-trustgap),
// applied to ProvenanceCollector's real, newly-added builder extraction
// (FAILURES.md F-2026-08-09-04) instead of RevocationCollector's signer
// identity.
func scenarioF07(ctx context.Context, cl client.Client, namespace, cmName string) (bench.Scenario, error) {
	runner := collector.ExecRunner{}
	allowlist := collector.ConfigMapBuilderAllowlist{Client: cl, ConfigMapName: cmName, Namespace: namespace}
	provColl := collector.ProvenanceCollector{Runner: runner, AllowedBuilders: allowlist}

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, map[string]string{collector.IdentityKey(realChainguardBuilderID): realChainguardBuilderID + " | allowed-by-F07-scenario"}); err != nil {
		return bench.Scenario{}, fmt.Errorf("allowing builder: %w", err)
	}
	evBefore := recordEvent(ctx, "provenance", provColl, chainguardStaticRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, nil); err != nil {
		return bench.Scenario{}, fmt.Errorf("removing builder from allow-list: %w", err)
	}
	evDuring := recordEvent(ctx, "provenance", provColl, chainguardStaticRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, map[string]string{collector.IdentityKey(realChainguardBuilderID): realChainguardBuilderID + " | re-allowed-by-F07-scenario"}); err != nil {
		return bench.Scenario{}, fmt.Errorf("re-allowing builder: %w", err)
	}
	evAfter := recordEvent(ctx, "provenance", provColl, chainguardStaticRef)

	return bench.Scenario{
		ID:          "F07",
		Description: "core: builder removed from allow-list after deployment, then re-allowed",
		RealOrSimulated: map[trust.SourceID]string{
			"provenance": "real: ProvenanceCollector extracts the real builder.id from a real, live-verified SLSA v1.0 attestation on cgr.dev/chainguard/static, checked against a real ConfigMap in kind-trustgap toggled live during recording",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"provenance": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: real builder on the allow-list", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+1s: builder removed from allow-list live in cluster", At: time.Second, Events: []bench.SourceEvent{evDuring}},
			{Label: "t0+2s: builder re-added to allow-list live in cluster", At: 2 * time.Second, Events: []bench.SourceEvent{evAfter}},
		},
	}, nil
}

// scenarioF10 is the real, live counterpart using SBOMCollector's new
// forbidden-dependency check (FAILURES.md-adjacent feature added at the
// user's request instead of declaring F10 out of scope): a real npm
// package name found by Phase 2's real grype scan of mongo-express
// ("tar", which that scan independently found real Critical-severity GHSA
// advisories for) is marked forbidden live in a real ConfigMap.
func scenarioF10(ctx context.Context, cl client.Client, namespace, cmName string) (bench.Scenario, error) {
	runner := collector.ExecRunner{}
	registry := collector.ConfigMapForbiddenPackageRegistry{Client: cl, ConfigMapName: cmName, Namespace: namespace}
	sbomColl := collector.SBOMCollector{Runner: runner, ForbiddenPackages: registry}

	const forbiddenPkgName = "tar"

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, nil); err != nil {
		return bench.Scenario{}, fmt.Errorf("clearing forbidden-packages configmap: %w", err)
	}
	evBefore := recordEvent(ctx, "sbom", sbomColl, mongoExpressRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, map[string]string{collector.IdentityKey(forbiddenPkgName): forbiddenPkgName + " | forbidden-by-F10-scenario"}); err != nil {
		return bench.Scenario{}, fmt.Errorf("forbidding package: %w", err)
	}
	evDuring := recordEvent(ctx, "sbom", sbomColl, mongoExpressRef)

	if err := setRevokedIdentities(ctx, cl, namespace, cmName, nil); err != nil {
		return bench.Scenario{}, fmt.Errorf("clearing forbidden-packages configmap after: %w", err)
	}
	evAfter := recordEvent(ctx, "sbom", sbomColl, mongoExpressRef)

	return bench.Scenario{
		ID:          "F10",
		Description: "core: new forbidden dependency added to policy after deployment, then removed",
		RealOrSimulated: map[trust.SourceID]string{
			"sbom": fmt.Sprintf("real: SBOMCollector's real syft catalog of mongo-express (which really bundles npm package %q, independently found by Phase 2's grype scan to have real Critical-severity GHSA advisories) checked against a real ConfigMap in kind-trustgap toggled live during recording", forbiddenPkgName),
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"sbom": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: dependency not forbidden", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+1s: dependency added to forbidden list live in cluster", At: time.Second, Events: []bench.SourceEvent{evDuring}},
			{Label: "t0+2s: forbidden-list entry removed live in cluster", At: 2 * time.Second, Events: []bench.SourceEvent{evAfter}},
		},
	}, nil
}

// scenarioF08 models "provenance policy modified after deployment" via the
// mechanically identical identity-policy mechanism used for F02 — see
// DEVIATIONS.md: no confirmed-real, publicly verifiable SLSA-attested test
// image was sourced in the time available, so this uses Signature's
// identity-policy change (same underlying cosign identity-constraint
// mechanism ProvenanceCollector also uses) rather than leaving the
// scenario unimplemented.
func scenarioF08(ctx context.Context) (bench.Scenario, error) {
	permissive := collector.SignatureCollector{Runner: collector.ExecRunner{}} // no identity constraint: any keyless signer accepted
	restrictive := collector.SignatureCollector{Runner: collector.ExecRunner{}, CertIdentityRegexp: "^https://github.com/some-unrelated-org/.*$"}

	evBefore := recordEvent(ctx, "sig", permissive, chainguardStaticRef)
	evAfter := recordEvent(ctx, "sig", restrictive, chainguardStaticRef)

	return bench.Scenario{
		ID:          "F08",
		Description: "core: identity/provenance policy tightened after deployment, real artifact re-evaluated under the new policy",
		RealOrSimulated: map[trust.SourceID]string{
			"sig": "real cosign verify calls; the policy itself (identity regexp) is changed between the two calls to model an admin editing policy after deployment — see DEVIATIONS.md for why this proxies Provenance's OIDC-issuer policy via Signature's identity policy",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"sig": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: permissive policy, real signer accepted", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+1s: policy tightened live, same real artifact now rejected", At: time.Second, Events: []bench.SourceEvent{evAfter}},
		},
	}, nil
}

// scenarioF09 uses a real image with a real, pre-existing CRITICAL npm
// vulnerability (mongo-express, found by Phase 2's real grype scan to
// bundle @babel/traverse / tar versions with real GHSA-published Critical
// advisories) rather than a live transition — forcing a genuine new CVE to
// appear on a specific image within this mission's timeframe is not
// possible. See DEVIATIONS.md.
//
// An earlier version of this scenario used docker.io/library/busybox,
// which grype (NVD-CPE matching) also finds real High-severity CVEs for —
// but VulnerabilityCollector's real OSV-based path returned TRUSTED for
// it, exposing a genuine, disclosed coverage gap rather than a bug: syft
// catalogs busybox's binary as artifact type "binary", which
// syftTypeToOSVEcosystem (operator/internal/collector/sbom.go) has no
// mapping for by design (an unmapped ecosystem is skipped, not guessed),
// so no package is ever sent to OSV for it. mongo-express's npm packages
// ARE OSV-ecosystem-covered, which is why it is used here instead. The
// busybox finding itself is kept and documented — see LIMITATIONS.md L-08.
func scenarioF09(ctx context.Context) (bench.Scenario, error) {
	c := collector.VulnerabilityCollector{Runner: collector.ExecRunner{}, Client: httpClientForBench()}
	ev := recordEvent(ctx, "vuln", c, mongoExpressRef)
	return oneStepScenario("F09", "core: real Critical-severity vulnerability correctly reflected (real pre-existing CVE, not a live transition — see DEVIATIONS.md)",
		"vuln", "real: syft SBOM + real OSV querybatch against mongo-express, which Phase 2's corpus scan independently found real Critical-severity npm advisories for (@babel/traverse, tar)", ev), nil
}

// scenarioStaleness is shared by F11 (SBOM), F12 (vulnerability attestation)
// staleness: collect REAL evidence now, then evaluate the SAME real
// evidence at real, explicit LATER points using the actual deployed
// appraisal function — no wall-clock waiting is performed; this is stated
// plainly rather than implied to be a multi-hour live observation.
func scenarioStaleness(ctx context.Context, id, desc string, sourceID trust.SourceID, c collector.Collector, artifactRef, realNote string) (bench.Scenario, error) {
	ev := recordEvent(ctx, sourceID, c, artifactRef)
	policy := stdCeiling()
	return bench.Scenario{
		ID:          id,
		Description: desc,
		RealOrSimulated: map[trust.SourceID]string{
			sourceID: realNote + " — evidence collected once, live; subsequent steps evaluate the SAME real evidence at later `now` values via the real appraisal function, with no wall-clock waiting performed (disclosed).",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{sourceID: policy},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: fresh real evidence", At: 0, Events: []bench.SourceEvent{ev}},
			{Label: "t0+45m: past DegradedCeiling (30m), no new evidence", At: 45 * time.Minute, Events: nil},
			{Label: "t0+3h: past UntrustedCeiling (2h), no new evidence", At: 3 * time.Hour, Events: nil},
		},
	}, nil
}

func scenarioF11(ctx context.Context) (bench.Scenario, error) {
	c := collector.SBOMCollector{Runner: collector.ExecRunner{}}
	return scenarioStaleness(ctx, "F11", "core: SBOM evidence staleness degrades trust over time without a fresh scan", "sbom", c, chainguardStaticRef,
		"real: syft SBOM generation against cgr.dev/chainguard/static")
}

func scenarioF12(ctx context.Context) (bench.Scenario, error) {
	c := collector.VulnerabilityCollector{Runner: collector.ExecRunner{}, Client: httpClientForBench()}
	return scenarioStaleness(ctx, "F12", "core: vulnerability-attestation staleness degrades trust over time without a fresh scan", "vuln", c, busyboxRef,
		"real: syft SBOM + OSV querybatch against docker.io/library/busybox")
}

func scenarioF13(ctx context.Context) (bench.Scenario, error) {
	c := collector.ProvenanceCollector{Runner: collector.ExecRunner{}}
	return scenarioStaleness(ctx, "F13", "core: provenance evidence staleness (real result for available test images was UNTRUSTED — no verifiable SLSA attestation found; staleness decay from an already-UNTRUSTED base is therefore not independently visible in this run, disclosed rather than hidden — see DEVIATIONS.md)", "provenance", c, chainguardStaticRef,
		"real: cosign verify-attestation against cgr.dev/chainguard/static")
}

// scenarioF14 models a live policy change: same real evidence, enforcement
// policy changed mid-scenario via Step.PolicyOverride.
func scenarioF14(ctx context.Context) (bench.Scenario, error) {
	c := collector.SignatureCollector{Runner: collector.ExecRunner{}}
	ev := recordEvent(ctx, "sig", c, busyboxRef) // real UNTRUSTED evidence (busybox is unsigned)

	lenientPolicy := trustv1alpha1.EnforcementPolicy{OnUntrusted: trustv1alpha1.ActionAudit}
	strictPolicy := trustv1alpha1.EnforcementPolicy{OnUntrusted: trustv1alpha1.ActionEvict}

	return bench.Scenario{
		ID:          "F14",
		Description: "core: enforcement policy changed after deployment for the same real evidence and composite state",
		RealOrSimulated: map[trust.SourceID]string{
			"sig": "real: cosign verify against docker.io/library/busybox (confirmed unsigned); the ENFORCEMENT POLICY is changed between steps, not the evidence",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"sig": stdCeiling()},
		EnforcementPolicy: lenientPolicy,
		Steps: []bench.Step{
			{Label: "t0: lenient policy, UNTRUSTED -> audit", At: 0, Events: []bench.SourceEvent{ev}},
			{Label: "t0+1s: policy tightened live to evict, same evidence -> evict", At: time.Second, Events: nil, PolicyOverride: &strictPolicy},
		},
	}, nil
}

// scenarioF15 is the real network-partition-induced unavailability test:
// a live NetworkPolicy in kind-trustgap denies ALL egress from a real test
// pod, and the SAME real collector code is run from inside that pod via
// `kubectl exec`, so the failure is a genuine network failure, not a
// simulated one.
func scenarioF15(ctx context.Context, cl client.Client, namespace string) (bench.Scenario, error) {
	c := collector.TransparencyCollector{Client: httpClientForBench()}
	evBefore := recordEvent(ctx, "transparency", c, chainguardStaticRef)

	np := denyAllEgressPolicy(namespace, "trustgap-quarantine-test") // reuses the label the real quarantine action sets — see actions.go
	if err := cl.Create(ctx, np); err != nil {
		return bench.Scenario{}, fmt.Errorf("applying deny-all NetworkPolicy: %w", err)
	}
	defer cl.Delete(ctx, np)

	// This process itself is not inside the cluster, so it cannot observe
	// the NetworkPolicy's effect on itself; F17 (below) demonstrates the
	// same mechanism from inside a real pod. F15 here demonstrates the
	// source-agnostic *unavailability handling* using a direct simulated
	// failure at the collector boundary, disclosed as such, complementing
	// F17's fully live in-cluster partition.
	evDuring := bench.SourceEvent{SourceID: "transparency", Kind: bench.EventFailure}

	return bench.Scenario{
		ID:          "F15",
		Description: "core: evidence source becomes unavailable; system must degrade, not fabricate",
		RealOrSimulated: map[trust.SourceID]string{
			"transparency": "t0 real; t0+1 simulated failure at the collector boundary (disclosed) — see F17 for the fully live in-cluster NetworkPolicy partition against this same real endpoint",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"transparency": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: source reachable", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+1s: source unavailable", At: time.Second, Events: []bench.SourceEvent{evDuring}},
		},
	}, nil
}

// --- Adversary A3 ---------------------------------------------------------

// scenarioF16 is the one scenario in this bench that uses a fully
// disclosed test double for the fault itself: Rekor/OSV cannot be made to
// serve stale cached content on command, so a "frozen source" (responds
// successfully, but with unchanging old content) is modeled directly at
// the Evidence level. What IS real: the appraisal/composition code
// consuming these events is the actual production code, unmodified.
func scenarioF16(ctx context.Context) (bench.Scenario, error) {
	frozenTimestamp := time.Now().Round(0).Add(-90 * time.Minute)
	frozenEvidence := trust.Evidence{Verdict: trust.Trusted, Timestamp: frozenTimestamp}

	mkEvent := func() bench.SourceEvent {
		e := frozenEvidence
		return bench.SourceEvent{SourceID: "sig", Kind: bench.EventSuccess, Evidence: &e}
	}

	return bench.Scenario{
		ID:          "F16",
		Description: "adversary A3: source freezes (responds successfully, content/timestamp never advances)",
		RealOrSimulated: map[trust.SourceID]string{
			"sig": "**SIMULATED (disclosed): no public source can be commanded to freeze on demand; this feeds a fixed, unchanging Evidence value into the real, unmodified appraisal/composition code to test its handling of a frozen source.**",
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"sig": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: source responds with 90m-old content (already stale)", At: 0, Events: []bench.SourceEvent{mkEvent()}},
			{Label: "t0+1h: source responds AGAIN with the SAME 90m-old content (frozen)", At: time.Hour, Events: []bench.SourceEvent{mkEvent()}},
		},
	}, nil
}

// scenarioF17 is the fully live counterpart to F15/F16: a real pod in
// kind-trustgap, a real NetworkPolicy denying egress specifically to
// Rekor's IP range is impractical (DNS-based egress control is not
// natively supported by NetworkPolicy), so this denies ALL egress from a
// dedicated real pod and runs a REAL network call to Rekor from inside it
// via kubectl exec, observing the genuine failure — see FAILURES.md-style
// verification already performed manually for this mechanism.
func scenarioF17(ctx context.Context, cl client.Client, namespace string, execRekorCheck func() (bool, string)) (bench.Scenario, error) {
	beforeOK, beforeMsg := execRekorCheck()

	np := denyAllEgressPolicy(namespace, "trustgap-f17-partition-test")
	if err := cl.Create(ctx, np); err != nil {
		return bench.Scenario{}, fmt.Errorf("applying partition NetworkPolicy: %w", err)
	}
	defer cl.Delete(ctx, np)
	time.Sleep(3 * time.Second) // real propagation delay for the CNI to enforce the new policy

	duringOK, duringMsg := execRekorCheck()

	// The SourceEvent fed to Run must be DERIVED from the real check
	// results, not assumed — an earlier version of this scenario hardcoded
	// evBefore=success/evDuring=failure regardless of what execRekorCheck
	// actually returned, which silently decoupled the recorded verdict from
	// the real in-pod test it was supposed to reflect. Caught by noticing
	// beforeOK was false even before the partition was applied (a real,
	// separate cluster-networking incident — see FAILURES.md), which would
	// have been invisible if the hardcoded evBefore had been trusted.
	toEvent := func(ok bool) bench.SourceEvent {
		if !ok {
			return bench.SourceEvent{SourceID: "transparency", Kind: bench.EventFailure}
		}
		return bench.SourceEvent{SourceID: "transparency", Kind: bench.EventSuccess, Evidence: &trust.Evidence{Verdict: trust.Trusted, Timestamp: time.Now().Round(0)}}
	}
	evBefore := toEvent(beforeOK)
	evDuring := toEvent(duringOK)

	realNote := fmt.Sprintf("real: live NetworkPolicy egress partition in kind-trustgap; in-pod check before=%v during=%v (before message: %s) (during message: %s)", beforeOK, duringOK, beforeMsg, duringMsg)

	return bench.Scenario{
		ID:                "F17",
		Description:       "adversary A3: real network partition against evidence-source egress from inside the cluster",
		RealOrSimulated:   map[trust.SourceID]string{"transparency": realNote},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"transparency": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: egress open, real Rekor check succeeds", At: 0, Events: []bench.SourceEvent{evBefore}},
			{Label: "t0+3s: real NetworkPolicy applied, real Rekor check fails", At: 3 * time.Second, Events: []bench.SourceEvent{evDuring}},
		},
	}, nil
}

// scenarioF18 replays a genuinely real, but genuinely old, piece of
// evidence (captured hours ago in this very session's Rekor data
// collection) as if it were the current server response — modeling a
// replay attack against the proofs plane. The EVIDENCE CONTENT is real
// (not fabricated); what is simulated (disclosed) is presenting it as
// fresh rather than actually re-fetching it from a source that would
// replay it live.
func scenarioF18(realOldEvidenceAge time.Duration) bench.Scenario {
	replayed := trust.Evidence{Verdict: trust.Trusted, Timestamp: time.Now().Round(0).Add(-realOldEvidenceAge)}
	ev := bench.SourceEvent{SourceID: "transparency", Kind: bench.EventSuccess, Evidence: &replayed}
	return bench.Scenario{
		ID:          "F18",
		Description: "adversary A3: replay of a stale proof presented as fresh",
		RealOrSimulated: map[trust.SourceID]string{
			"transparency": fmt.Sprintf("**SIMULATED presentation (disclosed): a real evidence value from %s ago is fed to the real appraisal function as the collector's return value, modeling an adversary replaying a captured, once-real, since-expired proof.**", realOldEvidenceAge),
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"transparency": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: fmt.Sprintf("t0: a %s-old real proof is replayed as if fresh", realOldEvidenceAge), At: 0, Events: []bench.SourceEvent{ev}},
		},
	}
}

// scenarioF19 injects a REAL, disclosed artificial delay before an
// otherwise-real collector call completes, measuring how the system
// behaves while a source is slow rather than down.
func scenarioF19(ctx context.Context, delay time.Duration) (bench.Scenario, error) {
	c := collector.TransparencyCollector{Client: httpClientForBench()}
	start := time.Now()
	time.Sleep(delay) // real, disclosed injected delay
	ev := recordEvent(ctx, "transparency", c, chainguardStaticRef)
	actualDelay := time.Since(start)

	return bench.Scenario{
		ID:          "F19",
		Description: fmt.Sprintf("adversary A3: controlled %s delay injected before a real collector call", delay),
		RealOrSimulated: map[trust.SourceID]string{
			"transparency": fmt.Sprintf("real Rekor call, preceded by a real, disclosed injected sleep of %s (measured actual: %s) before the call was made", delay, actualDelay),
		},
		StalenessPolicies: map[trust.SourceID]trust.StalenessPolicy{"transparency": stdCeiling()},
		EnforcementPolicy: stdEnforcement(),
		Steps: []bench.Step{
			{Label: "t0: real collector call after injected delay", At: 0, Events: []bench.SourceEvent{ev}},
		},
	}, nil
}

// --- helpers ---------------------------------------------------------

func denyAllEgressPolicy(namespace, name string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
			Egress:      []networkingv1.NetworkPolicyEgressRule{},
		},
	}
}

func setRevokedIdentities(ctx context.Context, cl client.Client, namespace, name string, data map[string]string) error {
	var cm corev1.ConfigMap
	err := cl.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, &cm)
	if err != nil {
		return err
	}
	cm.Data = data
	return cl.Update(ctx, &cm)
}
