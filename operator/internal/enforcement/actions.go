// Package enforcement implements the five enforcement actions: audit, block-new-replicas, prevent-rollout, quarantine, evict.
// Each is a real Kubernetes API operation — there is no "simulate eviction"
// mode; if the API call fails, Apply returns the real error.
package enforcement

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

const (
	labelQuarantined  = "trustgap.io/quarantined"
	annBlockScaleUp   = "trustgap.io/block-new-replicas"
	annEvictScaleZero = "trustgap.io/evict-scaled-to-zero"
)

// Executor applies enforcement actions against the workload named by a
// WorkloadRef. It supports Deployment workloads in this v1 — StatefulSet
// and DaemonSet are declared in the CRD's enum for forward compatibility
// but are not yet implemented; Apply returns an explicit
// ErrUnsupportedWorkloadKind rather than silently no-op'ing, so a caller
// cannot mistake "not implemented" for "applied".
type Executor struct {
	Client client.Client
}

var ErrUnsupportedWorkloadKind = fmt.Errorf("enforcement: only Deployment workloads are implemented in this version")

func (e Executor) Apply(ctx context.Context, action trustv1alpha1.EnforcementAction, w trustv1alpha1.WorkloadRef, reason string) error {
	switch action {
	case trustv1alpha1.ActionAudit:
		return nil // instrumentation-only; the caller (controller) emits the Event/TransitionRecord.
	case trustv1alpha1.ActionBlockNewReplicas:
		return e.blockNewReplicas(ctx, w)
	case trustv1alpha1.ActionPreventRollout:
		return e.preventRollout(ctx, w)
	case trustv1alpha1.ActionQuarantine:
		return e.quarantine(ctx, w)
	case trustv1alpha1.ActionEvict:
		return e.evict(ctx, w)
	default:
		return fmt.Errorf("enforcement: unknown action %q", action)
	}
}

func (e Executor) getDeployment(ctx context.Context, w trustv1alpha1.WorkloadRef) (*appsv1.Deployment, error) {
	if w.Kind != "Deployment" {
		return nil, ErrUnsupportedWorkloadKind
	}
	var dep appsv1.Deployment
	if err := e.Client.Get(ctx, types.NamespacedName{Name: w.Name, Namespace: w.Namespace}, &dep); err != nil {
		return nil, err
	}
	return &dep, nil
}

// blockNewReplicas caps spec.Replicas at the number of pods actually
// observed running for this workload right now, so the rollout/HPA cannot
// add capacity built from the untrusted image, while leaving already-
// running (and functioning) replicas untouched.
//
// It deliberately does NOT use dep.Status.ReadyReplicas: a first version
// did, and a real run against a real kind cluster caught that field reading 0 immediately after the
// Deployment had already reported Available — most likely a controller-
// runtime informer-cache lag on a freshly-started manager — which patched
// spec.Replicas to 0 and terminated a genuinely healthy workload. That is
// evict's job, not block-new-replicas', and the two must not collapse into
// each other under a stale read. Counting live pods directly is a stronger
// floor, and capping to 0 is refused outright: this action's entire point
// is "don't lose what's already running", so if it cannot observe any
// running pods it does nothing rather than guessing.
func (e Executor) blockNewReplicas(ctx context.Context, w trustv1alpha1.WorkloadRef) error {
	dep, err := e.getDeployment(ctx, w)
	if err != nil {
		return err
	}
	pods, err := e.listWorkloadPods(ctx, w)
	if err != nil {
		return err
	}
	current := int32(len(pods))
	if current == 0 {
		return nil // see doc comment: never cap to 0 via this action.
	}
	patch := client.MergeFrom(dep.DeepCopy())
	dep.Spec.Replicas = &current
	if dep.Annotations == nil {
		dep.Annotations = map[string]string{}
	}
	dep.Annotations[annBlockScaleUp] = "true"
	return e.Client.Patch(ctx, dep, patch)
}

// preventRollout uses Deployment's real spec.paused field (apps/v1), which
// stops the deployment controller from reconciling further template
// changes — this is the standard Kubernetes mechanism for this, not a
// bespoke one.
func (e Executor) preventRollout(ctx context.Context, w trustv1alpha1.WorkloadRef) error {
	dep, err := e.getDeployment(ctx, w)
	if err != nil {
		return err
	}
	patch := client.MergeFrom(dep.DeepCopy())
	dep.Spec.Paused = true
	return e.Client.Patch(ctx, dep, patch)
}

// quarantine labels the workload's pods and applies a default-deny
// NetworkPolicy scoped to that label, isolating them for forensics without
// terminating them.
func (e Executor) quarantine(ctx context.Context, w trustv1alpha1.WorkloadRef) error {
	pods, err := e.listWorkloadPods(ctx, w)
	if err != nil {
		return err
	}
	for i := range pods {
		p := &pods[i]
		patch := client.MergeFrom(p.DeepCopy())
		if p.Labels == nil {
			p.Labels = map[string]string{}
		}
		p.Labels[labelQuarantined] = "true"
		if err := e.Client.Patch(ctx, p, patch); err != nil {
			return err
		}
	}

	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("trustgap-quarantine-%s", w.Name),
			Namespace: w.Namespace,
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{labelQuarantined: "true"},
			},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
			// No Ingress/Egress rules specified => default-deny for
			// selected pods, per NetworkPolicy semantics.
		},
	}
	if err := e.Client.Create(ctx, np); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// evict removes the revoked artifact from a Deployment rather than only
// deleting the current Pod objects. A plain Eviction against a Deployment is
// insufficient for a digest-based security postcondition: the Deployment
// controller can immediately create replacement Pods using the same revoked
// image. Therefore this action first scales the Deployment to zero desired
// replicas, then calls the real Eviction subresource for the Pods observed
// before the scale-down. The result is the security-relevant postcondition
// the eviction experiment checks: no Running Pod remains using the revoked digest.
func (e Executor) evict(ctx context.Context, w trustv1alpha1.WorkloadRef) error {
	pods, err := e.listWorkloadPods(ctx, w)
	if err != nil {
		return err
	}
	dep, err := e.getDeployment(ctx, w)
	if err != nil {
		return err
	}
	patch := client.MergeFrom(dep.DeepCopy())
	zero := int32(0)
	dep.Spec.Replicas = &zero
	if dep.Annotations == nil {
		dep.Annotations = map[string]string{}
	}
	dep.Annotations[annEvictScaleZero] = "true"
	if err := e.Client.Patch(ctx, dep, patch); err != nil {
		return fmt.Errorf("scaling deployment %s/%s to zero before eviction: %w", w.Namespace, w.Name, err)
	}
	for i := range pods {
		p := &pods[i]
		eviction := &policyv1.Eviction{
			ObjectMeta: metav1.ObjectMeta{Name: p.Name, Namespace: p.Namespace},
		}
		if err := e.Client.SubResource("eviction").Create(ctx, p, eviction); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("evicting pod %s/%s: %w", p.Namespace, p.Name, err)
		}
	}
	return nil
}

func (e Executor) listWorkloadPods(ctx context.Context, w trustv1alpha1.WorkloadRef) ([]corev1.Pod, error) {
	dep, err := e.getDeployment(ctx, w)
	if err != nil {
		return nil, err
	}
	sel, err := metav1.LabelSelectorAsSelector(dep.Spec.Selector)
	if err != nil {
		return nil, err
	}
	var podList corev1.PodList
	if err := e.Client.List(ctx, &podList, client.InNamespace(w.Namespace), client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return nil, err
	}
	return podList.Items, nil
}
