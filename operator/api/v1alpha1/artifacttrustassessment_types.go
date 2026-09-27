/*
Copyright 2026 Ihsen Alaya.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SourceType enumerates the evidence collectors described in
// model/FORMAL_MODEL.md §2.1.
// +kubebuilder:validation:Enum=Signature;Transparency;Provenance;SBOM;Vulnerability;Revocation;ControlledEvidence
type SourceType string

const (
	SourceTypeSignature     SourceType = "Signature"     // cosign/Sigstore identity+signature
	SourceTypeTransparency  SourceType = "Transparency"   // Rekor inclusion
	SourceTypeProvenance    SourceType = "Provenance"     // SLSA/in-toto
	SourceTypeSBOM          SourceType = "SBOM"           // syft-produced SBOM freshness
	SourceTypeVulnerability SourceType = "Vulnerability"  // OSV (priority) / NVD (if keyed)
	SourceTypeRevocation    SourceType = "Revocation"     // explicit revocation feed
	// SourceTypeControlledEvidence is the controlled
	// signed evidence source (scripts/phase10/evidence_source.py) - a real,
	// network-retrieved, Ed25519-signed, monotonically versioned feed this
	// operator can drive end to end with a single real event, unlike every
	// other source above (each either an internet-scale retrospective
	// dataset or a ConfigMap-backed synthetic trigger).
	SourceTypeControlledEvidence SourceType = "ControlledEvidence"
)

// TrustState mirrors internal/trust.ChainState as a CRD-serializable string.
// It is intentionally a plain string type here (not an import of the
// internal package) because API types must be self-contained and versioned
// independently of internal implementation packages. "Unknown" is the
// pre-first-reconciliation sentinel described in model/FORMAL_MODEL.md §1.2
// — the controller never reads this field back into an appraisal, it always
// recomputes composite state fresh from stored evidence.
// +kubebuilder:validation:Enum=Unknown;UNTRUSTED;REVOKED;DEGRADED;TRUSTED
type TrustState string

const (
	TrustStateUnknown   TrustState = "Unknown"
	TrustStateUntrusted TrustState = "UNTRUSTED"
	TrustStateRevoked   TrustState = "REVOKED"
	TrustStateDegraded  TrustState = "DEGRADED"
	TrustStateTrusted   TrustState = "TRUSTED"
)

// EnforcementAction enumerates the supported enforcement actions, ordered here from least to most disruptive for
// readability only (this ordering is not a lattice and carries no
// composition semantics).
// +kubebuilder:validation:Enum=audit;block-new-replicas;prevent-rollout;quarantine;evict
type EnforcementAction string

const (
	ActionAudit             EnforcementAction = "audit"
	ActionBlockNewReplicas  EnforcementAction = "block-new-replicas"
	ActionPreventRollout    EnforcementAction = "prevent-rollout"
	ActionQuarantine        EnforcementAction = "quarantine"
	ActionEvict             EnforcementAction = "evict"
)

// Criticality is the secondary input (alongside per-source δ_i) to the
// Phase 4 staleness-budget scheduling problem.
// +kubebuilder:validation:Enum=Low;Medium;High;Critical
type Criticality string

const (
	CriticalityLow      Criticality = "Low"
	CriticalityMedium   Criticality = "Medium"
	CriticalityHigh     Criticality = "High"
	CriticalityCritical Criticality = "Critical"
)

// SourceSpec configures one evidence collector for this artifact.
type SourceSpec struct {
	// Type of evidence collector.
	Type SourceType `json:"type"`

	// DegradedCeiling: evidence from this source at least this old is
	// capped at DEGRADED regardless of content (StalenessPolicy in
	// internal/trust).
	DegradedCeiling metav1.Duration `json:"degradedCeiling"`

	// UntrustedCeiling: evidence from this source at least this old is
	// capped at UNTRUSTED. Must be >= DegradedCeiling.
	UntrustedCeiling metav1.Duration `json:"untrustedCeiling"`
}

// EnforcementPolicy maps composite trust states to the action the operator
// should take. Only REVOKED, DEGRADED, and UNTRUSTED are configurable — a
// TRUSTED artifact is never enforced against by definition.
type EnforcementPolicy struct {
	OnRevoked   EnforcementAction `json:"onRevoked"`
	OnDegraded  EnforcementAction `json:"onDegraded"`
	OnUntrusted EnforcementAction `json:"onUntrusted"`
}

// WorkloadRef identifies the workload this assessment's enforcement actions
// apply to.
type WorkloadRef struct {
	// +kubebuilder:validation:Enum=Deployment;StatefulSet;DaemonSet
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// ArtifactTrustAssessmentSpec defines the desired state of
// ArtifactTrustAssessment: which artifact, which evidence sources with what
// staleness ceilings, what staleness budget τ the reconciler must respect
// (model/FORMAL_MODEL.md §3, P1), and what to do at each trust level.
type ArtifactTrustAssessmentSpec struct {
	// ArtifactRef is the fully-qualified, digest-pinned image reference,
	// e.g. "ghcr.io/example/app@sha256:...".
	// +kubebuilder:validation:Pattern=`^.+@sha256:[a-f0-9]{64}$`
	ArtifactRef string `json:"artifactRef"`

	// Sources are the evidence collectors that must be consulted for this
	// artifact. At least one is required — see internal/trust.Composite,
	// which panics on an empty observation set by design (that is a
	// configuration error, not an UNKNOWN case).
	// +kubebuilder:validation:MinItems=1
	Sources []SourceSpec `json:"sources"`

	// StalenessBudget is τ: the maximum interval the reconciler may let
	// pass between checks of any configured source for this artifact
	// (model/FORMAL_MODEL.md §3).
	StalenessBudget metav1.Duration `json:"stalenessBudget"`

	// SchedulingStrategy selects one of the five schedulers compared in
	// Phase 4 (model/SCHEDULING_MODEL.md §3-4). Defaults to
	// PeriodicUniform (the behavior this field did not change) when empty,
	// so existing specs from before Phase 4 remain valid.
	// +kubebuilder:validation:Enum=PeriodicUniform;EventDriven;Hybrid;Adaptive;NaiveRecheckAll
	// +optional
	SchedulingStrategy string `json:"schedulingStrategy,omitempty"`

	Criticality Criticality `json:"criticality"`

	EnforcementPolicy EnforcementPolicy `json:"enforcementPolicy"`

	Workload WorkloadRef `json:"workload"`
}

// SourceStatus is the observed per-source state, carrying exactly the
// instrumentation the measurement study needs: state, evidence age, and whether
// the source has ever been observed.
type SourceStatus struct {
	Type SourceType `json:"type"`
	// +kubebuilder:validation:Enum=UNTRUSTED;REVOKED;DEGRADED;TRUSTED
	State ChainStateValue `json:"state"`
	// EvidenceAge is the age of the evidence this State was computed from,
	// at the time this status was written. Display/reporting value only —
	// reconstructing evidence on the next reconcile must use
	// EvidenceTimestamp, not derive a timestamp from this Duration (see
	// EvidenceTimestamp's doc comment).
	EvidenceAge metav1.Duration `json:"evidenceAge"`
	Observed    bool            `json:"observed"`
	LastCheckedAt metav1.Time   `json:"lastCheckedAt,omitempty"`
	// EvidenceTimestamp is the real timestamp of the most recently,
	// successfully retrieved evidence (zero if Observed is false). The
	// controller persists this directly and restores from it verbatim on
	// the next reconcile — it must never be reconstructed as
	// `now - EvidenceAge`, because EvidenceAge is relative to the moment
	// it was computed, so re-deriving "now - age" against a LATER now
	// silently loses however much time has passed since that age was
	// written. That exact bug meant age computed from repeated collector
	// failures reset to ~0 every reconcile instead of accumulating,
	// making DEGRADED unreachable through real staleness (found live
	// while validating the H3 fault-injection trials).
	// +optional
	EvidenceTimestamp metav1.Time `json:"evidenceTimestamp,omitempty"`
}

// ChainStateValue is the CRD-serializable form of internal/trust.ChainState
// (excluding Unknown, which per model/FORMAL_MODEL.md §1.2 is never a value
// a per-source appraisal produces).
// +kubebuilder:validation:Enum=UNTRUSTED;REVOKED;DEGRADED;TRUSTED
type ChainStateValue string

// TransitionRecord is the mandatory instrumentation event for every state
// transition: which source's evidence was binding (the argmin of the meet),
// how old it was, and when the decision was made. Without this, no measurement of Δ_rec or Δ_enf is possible.
type TransitionRecord struct {
	From              TrustState        `json:"from"`
	To                TrustState        `json:"to"`
	BindingSource     SourceType        `json:"bindingSource"`
	BindingEvidenceAge metav1.Duration  `json:"bindingEvidenceAge"`
	Timestamp         metav1.Time       `json:"timestamp"`
	EnforcementAction EnforcementAction `json:"enforcementAction,omitempty"`
}

// ArtifactTrustAssessmentStatus defines the observed state of
// ArtifactTrustAssessment.
type ArtifactTrustAssessmentStatus struct {
	// TrustState is CT(a,t): the composite trust state. "Unknown" only
	// before the first reconciliation ever completes for this object.
	TrustState TrustState `json:"trustState,omitempty"`

	SourceStates []SourceStatus `json:"sourceStates,omitempty"`

	// LastTransition records the most recent state change with its
	// instrumentation. History beyond the most recent transition is
	// carried by Kubernetes Events, not by this field, to keep the object
	// small — full transition history for measurement purposes is read
	// from the event stream (see bench/ and results/), not from status.
	LastTransition *TransitionRecord `json:"lastTransition,omitempty"`

	CurrentEnforcementAction EnforcementAction `json:"currentEnforcementAction,omitempty"`

	// LastWorkloadGeneration is the target workload's Generation as of the
	// last reconcile that observed it. Used by the EventDriven and Hybrid
	// schedulers (model/SCHEDULING_MODEL.md §3) to tell "this reconcile was
	// triggered by a real workload change" apart from "this reconcile is
	// just the periodic safety net firing" — controller-runtime does not
	// expose the triggering cause directly, so this is compared against
	// the workload's current Generation each reconcile instead.
	LastWorkloadGeneration int64 `json:"lastWorkloadGeneration,omitempty"`

	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

//+kubebuilder:object:root=true
//+kubebuilder:subresource:status
//+kubebuilder:printcolumn:name="Trust",type=string,JSONPath=`.status.trustState`
//+kubebuilder:printcolumn:name="Action",type=string,JSONPath=`.status.currentEnforcementAction`
//+kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// ArtifactTrustAssessment is the Schema for the artifacttrustassessments API
type ArtifactTrustAssessment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ArtifactTrustAssessmentSpec   `json:"spec,omitempty"`
	Status ArtifactTrustAssessmentStatus `json:"status,omitempty"`
}

//+kubebuilder:object:root=true

// ArtifactTrustAssessmentList contains a list of ArtifactTrustAssessment
type ArtifactTrustAssessmentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ArtifactTrustAssessment `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ArtifactTrustAssessment{}, &ArtifactTrustAssessmentList{})
}
