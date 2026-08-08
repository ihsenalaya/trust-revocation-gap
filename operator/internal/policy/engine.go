// Package policy implements the mapping from a composite trust state to an
// enforcement action — the "moteur de politique" component named in the
// mission brief. It is deliberately a single small pure function: the
// policy itself (which action for which state) is operator-configured data
// (ArtifactTrustAssessmentSpec.EnforcementPolicy), not logic baked in here.
package policy

import (
	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// Decide maps a composite trust.ChainState to the EnforcementAction
// configured for it. A TRUSTED artifact is never enforced against — there
// is no configurable action for it, by construction (see
// ArtifactTrustAssessmentSpec.EnforcementPolicy, which has no OnTrusted
// field): "ok" in this model, mirroring the never-observed convention in
// internal/trust, means "no license to act", not an action.
func Decide(state trust.ChainState, p trustv1alpha1.EnforcementPolicy) (trustv1alpha1.EnforcementAction, bool) {
	switch state {
	case trust.Revoked:
		return p.OnRevoked, true
	case trust.Degraded:
		return p.OnDegraded, true
	case trust.Untrusted:
		return p.OnUntrusted, true
	case trust.Trusted:
		return "", false
	default:
		return "", false
	}
}
