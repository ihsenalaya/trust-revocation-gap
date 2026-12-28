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

package controller

import (
	"context"
	"fmt"
	trgtrace "github.com/ihsenalaya/trust-revocation-gap/operator/internal/trgtrace"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcontroller "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/types"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/enforcement"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/policy"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/scheduling"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

// RevokedIdentitiesConfigMap is the well-known ConfigMap name
// RevocationCollector checks against, in the same namespace as the
// ArtifactTrustAssessment. Phase 3's fault bench (F05/F06/F07) drives this
// controller by editing that ConfigMap, not by touching operator code.
const RevokedIdentitiesConfigMap = "trustgap-revoked-identities"

// AllowedBuildersConfigMap is the well-known ConfigMap ProvenanceCollector
// checks builder identities against (F07: builder removed from allow-list).
const AllowedBuildersConfigMap = "trustgap-allowed-builders"

// ForbiddenPackagesConfigMap is the well-known ConfigMap SBOMCollector
// checks cataloged package names against (F10: new forbidden dependency).
const ForbiddenPackagesConfigMap = "trustgap-forbidden-packages"

// FaultInjectionConfigMap is the well-known ConfigMap Phase 5's H3
// (transient source unavailability) trials use via
// collector.ConfigMapFaultInjector — see that type's doc comment for why
// this replaced a real NetworkPolicy-based network partition.
const FaultInjectionConfigMap = "trustgap-fault-injection"

// ControlledEvidenceConfigMap is the well-known ConfigMap
// collector.ControlledEvidenceCollector reads its target service's
// baseURL and trustedPublicKeyB64 keys from — kept
// out of the CRD spec itself, matching how Revocation/Provenance/SBOM's
// registries are also ConfigMap-backed rather than inline spec fields, so
// this evidence source's own address/key rotation does not require
// touching every ArtifactTrustAssessment that uses it.
const ControlledEvidenceConfigMap = "trustgap-controlled-evidence"

// ArtifactTrustAssessmentReconciler reconciles a ArtifactTrustAssessment object
type ArtifactTrustAssessmentReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder record.EventRecorder

	// HTTPClient and CommandRunner are overridable for integration tests
	// under envtest; production wiring (main.go) uses http.DefaultClient
	// and collector.ExecRunner{}.
	HTTPClient    collector.HTTPDoer
	CommandRunner collector.CommandRunner

	// Enforcer applies enforcement actions. Overridable for tests; nil in
	// production wiring means SetupWithManager fills it in from Client.
	Enforcer interface {
		Apply(ctx context.Context, action trustv1alpha1.EnforcementAction, w trustv1alpha1.WorkloadRef, reason string) error
	}

	// FaultInjector is overridable for tests; nil in production wiring
	// means Reconcile builds collector.ConfigMapFaultInjector from Client.
	FaultInjector collector.FaultInjector

	// MaxConcurrentReconciles configures the single most direct lever over
	// this controller's real throughput ceiling (Phase 6, H4): with the
	// controller-runtime default of 1, N ArtifactTrustAssessments compete
	// for one worker regardless of any individual object's own
	// stalenessBudget, so achieved check rate saturates well below
	// N/tau as N grows — the controller's workqueue concurrency, not
	// anything about an individual collector call, is the structural
	// limiting factor Phase 6 measures. 0 defers to controller-runtime's
	// own default (1).
	MaxConcurrentReconciles int
}

//+kubebuilder:rbac:groups=trust.trustgap.io,resources=artifacttrustassessments,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=trust.trustgap.io,resources=artifacttrustassessments/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=trust.trustgap.io,resources=artifacttrustassessments/finalizers,verbs=update
//+kubebuilder:rbac:groups="",resources=configmaps,verbs=get;list;watch
//+kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch;patch
//+kubebuilder:rbac:groups="",resources=pods/eviction,verbs=create
//+kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;patch
//+kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;list;watch;create
//+kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Reconcile computes CT(a,t) for one ArtifactTrustAssessment by running each
// configured collector, folding the results with trust.CompositeWithExplanation,
// and — if the composite state changed — recording the mandatory
// instrumentation (model/FORMAL_MODEL.md) and applying
// the configured enforcement action.
func (r *ArtifactTrustAssessmentReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ctx = trgtrace.Rec(ctx)
	logger := log.FromContext(ctx)

	var ata trustv1alpha1.ArtifactTrustAssessment
	if err := r.Get(ctx, req.NamespacedName, &ata); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	now := time.Now()
	reconcileStart := now
	var collectorPhaseDuration, verificationPhaseDuration, statusPhaseDuration time.Duration
	// Phase durations are recorded via defer so every exit path (including early error
	// returns) reports whatever partial phase durations it actually
	// accumulated, rather than only the success path.
	defer func() {
		reconcilePhaseDurationSeconds.WithLabelValues("collector").Observe(collectorPhaseDuration.Seconds())
		reconcilePhaseDurationSeconds.WithLabelValues("verification").Observe(verificationPhaseDuration.Seconds())
		reconcilePhaseDurationSeconds.WithLabelValues("status_update").Observe(statusPhaseDuration.Seconds())
		reconcilePhaseDurationSeconds.WithLabelValues("reconcile_total").Observe(time.Since(reconcileStart).Seconds())
	}()
	prevBySource := indexSourceStatus(ata.Status.SourceStates)

	strategy := scheduling.Strategy(ata.Spec.SchedulingStrategy)
	if strategy == "" {
		strategy = scheduling.PeriodicUniform // unset specs keep the pre-Phase-4 behavior exactly.
	}
	tau := ata.Spec.StalenessBudget.Duration

	// workloadChanged is how EventDriven/Hybrid tell "a real workload
	// change woke us up" apart from "the periodic safety net fired" —
	// see LastWorkloadGeneration's doc comment. A lookup failure (e.g. the
	// workload doesn't exist, as in some bench smoke tests) is treated as
	// "unknown", which conservatively means every source gets checked
	// this reconcile — the same fail-safe direction as every other
	// unknown/error case in this codebase.
	workloadChanged := true
	var currentWorkloadGeneration int64
	if dep, err := r.getWorkloadGeneration(ctx, ata.Spec.Workload); err == nil {
		currentWorkloadGeneration = dep
		workloadChanged = dep != ata.Status.LastWorkloadGeneration
	}

	observations := make([]trust.Observation, 0, len(ata.Spec.Sources))
	newSourceStatus := make([]trustv1alpha1.SourceStatus, 0, len(ata.Spec.Sources))
	nextDueAt := make([]time.Time, 0, len(ata.Spec.Sources))

	for _, spec := range ata.Spec.Sources {
		src := trust.NewSource(trust.SourceID(spec.Type))
		prev, hasPrev := prevBySource[spec.Type]
		if hasPrev && prev.Observed {
			// Restore the real evidence timestamp verbatim — never derive
			// one from EvidenceAge (see EvidenceTimestamp's doc comment):
			// that reconstruction is relative to the reconcile that wrote
			// it, so replaying it against this reconcile's now would
			// silently zero out however much time has actually passed.
			src.RecordSuccess(trust.Evidence{
				Verdict:   chainStateFromAPI(prev.State),
				Timestamp: prev.EvidenceTimestamp.Time,
			})
		}

		lastChecked := now // never-checked sources are always due immediately.
		if hasPrev && !prev.LastCheckedAt.IsZero() {
			lastChecked = prev.LastCheckedAt.Time
		}
		dueInterval := scheduling.NextDue(strategy, tau, ata.Spec.Criticality, 0, spec.DegradedCeiling.Duration)

		isDue := !hasPrev
		switch {
		case strategy == scheduling.EventDriven:
			// No periodic component at all: only a real workload change
			// (or never having checked before) justifies a real call —
			// see model/SCHEDULING_MODEL.md §3's structural prediction
			// that this strategy misses uncorrelated (A3-class) faults.
			isDue = isDue || workloadChanged
		case strategy == scheduling.Hybrid && workloadChanged:
			// The event-driven half of Hybrid: a real change forces an
			// immediate check regardless of the periodic due time.
			isDue = true
		default:
			isDue = isDue || now.Sub(lastChecked) >= dueInterval
		}

		checkedNow := lastChecked
		if isDue {
			collectorPhaseStart := time.Now()
			injector := r.FaultInjector
			if injector == nil {
				injector = collector.ConfigMapFaultInjector{Client: r.Client, ConfigMapName: FaultInjectionConfigMap, Namespace: ata.Namespace}
			}
			unavailable, err := injector.IsUnavailable(ctx, spec.Type)
			if err != nil {
				return ctrl.Result{}, err // configuration error, not a runtime collector failure
			}
			if unavailable {
				// A deliberately, transparently injected fault (see
				// collector.ConfigMapFaultInjector) — not a real collector
				// failure, logged as such so this is never mistaken for an
				// organically observed outage. (I) still holds: no
				// evidence is fabricated, RecordFailure is the same no-op
				// a real failure would trigger.
				logger.Info("SIMULATED fault injection: source marked unavailable, skipping real collector call", "source", spec.Type)
				src.RecordFailure()
			} else {
				coll, err := r.buildCollector(spec.Type, ata.Namespace)
				if err != nil {
					return ctrl.Result{}, err // configuration error, not a runtime collector failure
				}
				measurement := trgtrace.Begin(ctx, ata.Spec.ArtifactRef, string(strategy), string(spec.Type))
				measurement.Inc(collectorCallsTotal.WithLabelValues(string(spec.Type), string(strategy)).Inc)
				// Every collector already threads ctx into its exec.CommandContext
				// or http.NewRequestWithContext call (collector.ExecRunner,
				// TransparencyCollector, VulnerabilityCollector), but the ctx
				// controller-runtime hands Reconcile has no deadline of its own.
				// Without a bound here, a collector whose network path is fully
				// blocked (a real NetworkPolicy partition, or a genuinely slow
				// upstream) does not fail — it hangs for however long the
				// underlying OS/DNS/TCP stack takes to give up on its own,
				// which this project measured directly at upward of 60s for a
				// real cosign call under a full egress block — long enough to outlast any reasonable
				// fault-injection window and mask a real, in-progress
				// staleness event behind stale-but-still-fresh status.
				// collectorTimeout makes the failure deterministic and fast
				// instead of leaving it to chance.
				collectCtx, cancel := context.WithTimeout(ctx, collectorTimeout(spec.Type))
				ev, err := coll.Collect(measurement.Context(collectCtx), ata.Spec.ArtifactRef)
				measurement.Done(err != nil)
				cancel()
				if err != nil {
					// (I): a failed collection must never fabricate evidence.
					logger.Error(err, "collector failed; evidence age will grow, no new evidence recorded", "source", spec.Type)
					src.RecordFailure()
				} else {
					src.RecordSuccess(ev)
				}
			}
			checkedNow = now
			collectorPhaseDuration += time.Since(collectorPhaseStart)
		} else {
			collectorCallsSkippedTotal.WithLabelValues(string(spec.Type), string(strategy)).Inc()
		}

		verificationPhaseStart := time.Now()
		stalenessPolicy := trust.StalenessPolicy{
			DegradedCeiling:  spec.DegradedCeiling.Duration,
			UntrustedCeiling: spec.UntrustedCeiling.Duration,
		}
		obs := src.Appraise(now, stalenessPolicy)
		verificationPhaseDuration += time.Since(verificationPhaseStart)
		observations = append(observations, obs)
		evidenceTimestamp, _ := src.EvidenceTimestamp() // zero value if !obs.Observed, which is correct
		newSourceStatus = append(newSourceStatus, trustv1alpha1.SourceStatus{
			Type:              spec.Type,
			State:             chainStateToAPI(obs.State),
			EvidenceAge:       metav1.Duration{Duration: obs.Age},
			Observed:          obs.Observed,
			LastCheckedAt:     metav1.NewTime(checkedNow),
			EvidenceTimestamp: metav1.NewTime(evidenceTimestamp),
		})
		if scheduling.IsPeriodic(strategy) {
			nextDueAt = append(nextDueAt, checkedNow.Add(dueInterval))
		}
	}

	ata.Status.LastWorkloadGeneration = currentWorkloadGeneration

	compositeStart := time.Now()
	composite, binding := trust.CompositeWithExplanation(observations)
	verificationPhaseDuration += time.Since(compositeStart)
	newTrustState := trustStateToAPI(composite)
	prevTrustState := ata.Status.TrustState
	if prevTrustState == "" {
		prevTrustState = trustv1alpha1.TrustStateUnknown // display-only sentinel; never fed back above.
	}

	ata.Status.SourceStates = newSourceStatus
	ata.Status.TrustState = newTrustState
	ata.Status.ObservedGeneration = ata.Generation

	if newTrustState != prevTrustState {
		action, hasAction := policy.Decide(composite, ata.Spec.EnforcementPolicy)
		trgtrace.Status(ctx, "decision", string(ata.UID), ata.Name, ata.ResourceVersion, string(ata.Status.TrustState), string(action), false)
		record := &trustv1alpha1.TransitionRecord{
			From:               prevTrustState,
			To:                 newTrustState,
			BindingSource:      sourceTypeOf(binding.ID),
			BindingEvidenceAge: metav1.Duration{Duration: binding.Age},
			Timestamp:          metav1.NewTime(now),
		}
		if hasAction {
			record.EnforcementAction = action
			if err := r.enforcer().Apply(ctx, action, ata.Spec.Workload, fmt.Sprintf("trust state %s -> %s", prevTrustState, newTrustState)); err != nil {
				logger.Error(err, "enforcement action failed", "action", action)
				r.Recorder.Eventf(&ata, corev1.EventTypeWarning, "EnforcementFailed", "action %s failed: %v", action, err)
				// Status is still written below with the attempted action
				// recorded — a failed enforcement attempt is itself part
				// of the traceable history, not something to hide.
			}
			ata.Status.CurrentEnforcementAction = action
		} else {
			ata.Status.CurrentEnforcementAction = ""
		}
		ata.Status.LastTransition = record

		r.Recorder.Eventf(&ata, corev1.EventTypeNormal, "TrustStateTransition",
			"%s -> %s (binding source=%s age=%s)", prevTrustState, newTrustState, record.BindingSource, binding.Age)
	}

	statusPhaseStart := time.Now()
	trgtrace.Status(ctx, "request", string(ata.UID), ata.Name, ata.ResourceVersion, string(ata.Status.TrustState), string(ata.Status.CurrentEnforcementAction), false)
	statusErr := r.Status().Update(ctx, &ata)
	trgtrace.Status(ctx, "response", string(ata.UID), ata.Name, ata.ResourceVersion, string(ata.Status.TrustState), string(ata.Status.CurrentEnforcementAction), statusErr != nil)
	statusPhaseDuration += time.Since(statusPhaseStart)
	if statusErr != nil {
		return ctrl.Result{}, statusErr
	}

	if len(nextDueAt) == 0 {
		// Pure EventDriven with no periodic component at all: only a
		// workload watch event (SetupWithManager's Watches) or an external
		// change to this object will trigger the next reconcile.
		return ctrl.Result{}, nil
	}
	soonest := nextDueAt[0]
	for _, t := range nextDueAt[1:] {
		if t.Before(soonest) {
			soonest = t
		}
	}
	// max(..., time.Second) avoids busy-looping if a due time has already passed.
	requeueAfter := max(soonest.Sub(now), time.Second)
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// getWorkloadGeneration fetches the target workload's real Generation, so
// EventDriven/Hybrid (model/SCHEDULING_MODEL.md §3) can tell a genuine
// workload change apart from the periodic safety net firing. Only
// Deployment is implemented, matching enforcement.Executor's current
// scope (operator/internal/enforcement/actions.go) — the same
// ErrUnsupportedWorkloadKind boundary, not a new, separate limitation.
func (r *ArtifactTrustAssessmentReconciler) getWorkloadGeneration(ctx context.Context, w trustv1alpha1.WorkloadRef) (int64, error) {
	if w.Kind != "Deployment" {
		return 0, enforcement.ErrUnsupportedWorkloadKind
	}
	var dep appsv1.Deployment
	if err := r.Get(ctx, types.NamespacedName{Name: w.Name, Namespace: w.Namespace}, &dep); err != nil {
		return 0, err
	}
	return dep.Generation, nil
}

func (r *ArtifactTrustAssessmentReconciler) enforcer() interface {
	Apply(ctx context.Context, action trustv1alpha1.EnforcementAction, w trustv1alpha1.WorkloadRef, reason string) error
} {
	if r.Enforcer != nil {
		return r.Enforcer
	}
	return enforcement.Executor{Client: r.Client}
}

// collectorTimeout bounds one collector's real work per reconcile. Signature,
// Transparency, Provenance, and Revocation are each a single cosign
// invocation or Rekor/registry API round-trip — genuinely slow only under a
// network fault, so 8s comfortably covers normal operation (a live check
// against cgr.dev/chainguard/static + Rekor typically completes in 1-3s)
// while still being short enough for a fault-injection experiment's blip
// window to reliably observe the resulting staleness. SBOM (syft cataloging)
// and Vulnerability (OSV batch + per-ID follow-up calls) are real, measured
// outliers: this project's own Phase 2 corpus scan
// (data/raw/grype/*.meta.json) recorded a median of 57s and a p90 of 125s
// for a full image scan, so their budgets are set generously long — this
// timeout exists only to bound a worst-case hang, not to constrain normal,
// successful operation.
func collectorTimeout(t trustv1alpha1.SourceType) time.Duration {
	switch t {
	case trustv1alpha1.SourceTypeSBOM:
		return 90 * time.Second
	case trustv1alpha1.SourceTypeVulnerability:
		return 45 * time.Second
	default: // Signature, Transparency, Provenance, Revocation
		return 8 * time.Second
	}
}

func (r *ArtifactTrustAssessmentReconciler) buildCollector(t trustv1alpha1.SourceType, namespace string) (collector.Collector, error) {
	runner := r.CommandRunner
	if runner == nil {
		runner = collector.ExecRunner{}
	}
	httpClient := r.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	switch t {
	case trustv1alpha1.SourceTypeSignature:
		return collector.SignatureCollector{Runner: runner}, nil
	case trustv1alpha1.SourceTypeTransparency:
		return collector.TransparencyCollector{Client: httpClient}, nil
	case trustv1alpha1.SourceTypeProvenance:
		return collector.ProvenanceCollector{
			Runner: runner,
			AllowedBuilders: collector.ConfigMapBuilderAllowlist{
				Client:        r.Client,
				ConfigMapName: AllowedBuildersConfigMap,
				Namespace:     namespace,
			},
		}, nil
	case trustv1alpha1.SourceTypeSBOM:
		return collector.SBOMCollector{
			Runner: runner,
			ForbiddenPackages: collector.ConfigMapForbiddenPackageRegistry{
				Client:        r.Client,
				ConfigMapName: ForbiddenPackagesConfigMap,
				Namespace:     namespace,
			},
		}, nil
	case trustv1alpha1.SourceTypeVulnerability:
		return collector.VulnerabilityCollector{Runner: runner, Client: httpClient}, nil
	case trustv1alpha1.SourceTypeRevocation:
		return collector.RevocationCollector{
			Runner: runner,
			Registry: collector.ConfigMapRevocationRegistry{
				Client:        r.Client,
				ConfigMapName: RevokedIdentitiesConfigMap,
				Namespace:     namespace,
			},
		}, nil
	case trustv1alpha1.SourceTypeControlledEvidence:
		return collector.ControlledEvidenceCollector{
			Client: httpClient,
			Config: collector.ConfigMapControlledEvidenceConfig{
				Client:        r.Client,
				ConfigMapName: ControlledEvidenceConfigMap,
				Namespace:     namespace,
			},
		}, nil
	default:
		return nil, fmt.Errorf("no collector registered for source type %q", t)
	}
}

func indexSourceStatus(statuses []trustv1alpha1.SourceStatus) map[trustv1alpha1.SourceType]trustv1alpha1.SourceStatus {
	m := make(map[trustv1alpha1.SourceType]trustv1alpha1.SourceStatus, len(statuses))
	for _, s := range statuses {
		m[s.Type] = s
	}
	return m
}

func sourceTypeOf(id trust.SourceID) trustv1alpha1.SourceType { return trustv1alpha1.SourceType(id) }

func chainStateToAPI(s trust.ChainState) trustv1alpha1.ChainStateValue {
	switch s {
	case trust.Untrusted:
		return "UNTRUSTED"
	case trust.Revoked:
		return "REVOKED"
	case trust.Degraded:
		return "DEGRADED"
	case trust.Trusted:
		return "TRUSTED"
	default:
		return "UNTRUSTED"
	}
}

func chainStateFromAPI(s trustv1alpha1.ChainStateValue) trust.ChainState {
	switch s {
	case "REVOKED":
		return trust.Revoked
	case "DEGRADED":
		return trust.Degraded
	case "TRUSTED":
		return trust.Trusted
	default:
		return trust.Untrusted
	}
}

func trustStateToAPI(s trust.ChainState) trustv1alpha1.TrustState {
	switch s {
	case trust.Untrusted:
		return trustv1alpha1.TrustStateUntrusted
	case trust.Revoked:
		return trustv1alpha1.TrustStateRevoked
	case trust.Degraded:
		return trustv1alpha1.TrustStateDegraded
	case trust.Trusted:
		return trustv1alpha1.TrustStateTrusted
	default:
		return trustv1alpha1.TrustStateUnknown
	}
}

// mapWorkloadToAssessments is what makes EventDriven/Hybrid
// (model/SCHEDULING_MODEL.md §3) actually work in the real, deployed
// manager rather than only in direct-call tests: without a watch on the
// referenced workload, nothing ever wakes up a reconcile when that
// workload changes — this was a real gap found only by observing the live
// manager's logs during an enforcement experiment, not by any unit test, because every existing test
// (including the scheduling-strategy envtest suite) called Reconcile
// directly and so never exercised whether a watch event fires it.
func (r *ArtifactTrustAssessmentReconciler) mapWorkloadToAssessments(ctx context.Context, obj client.Object) []reconcile.Request {
	dep, ok := obj.(*appsv1.Deployment)
	if !ok {
		return nil
	}
	var list trustv1alpha1.ArtifactTrustAssessmentList
	if err := r.List(ctx, &list, client.InNamespace(dep.Namespace)); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for _, ata := range list.Items {
		if ata.Spec.Workload.Kind == "Deployment" && ata.Spec.Workload.Name == dep.Name && ata.Spec.Workload.Namespace == dep.Namespace {
			reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: ata.Name, Namespace: ata.Namespace}})
		}
	}
	return reqs
}

// SetupWithManager sets up the controller with the Manager.
func (r *ArtifactTrustAssessmentReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorderFor("trustgap-operator")
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&trustv1alpha1.ArtifactTrustAssessment{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(r.mapWorkloadToAssessments)).
		WithOptions(ctrlcontroller.Options{MaxConcurrentReconciles: r.MaxConcurrentReconciles}).
		Complete(r)
}
