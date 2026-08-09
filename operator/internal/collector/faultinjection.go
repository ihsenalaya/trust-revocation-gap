package collector

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	trustv1alpha1 "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// FaultInjector lets a controlled experiment (Phase 5's H3 transient-
// unavailability trials) mark one evidence source as unavailable for the
// next reconcile, deterministically and instantly — see
// ConfigMapFaultInjector's doc comment for why this exists instead of a
// real network partition.
type FaultInjector interface {
	IsUnavailable(ctx context.Context, sourceType trustv1alpha1.SourceType) (bool, error)
}

// ConfigMapFaultInjector is the production FaultInjector: a real
// Kubernetes ConfigMap the test harness writes to.
//
// It exists because a real NetworkPolicy blocking the operator pod's
// egress was tried first for H3 and found to have the wrong blast radius
// in this environment: `egress: []` also cuts the operator off from the
// Kubernetes API server and DNS it needs just to read the object or write
// a status update, so no observation — successful or failed — could be
// recorded during the fault window at all; and a real `cosign verify`
// call under a full egress block was independently measured (live, from
// inside the operator pod) to hang upward of 60s without erroring, far
// longer than any reasonable fault-injection window (see FAILURES.md).
// This mechanism isolates exactly the one thing H3 needs to vary — "is
// source S reachable" — from everything else the controller depends on,
// and fails deterministically and instantly instead of at the mercy of
// DNS/CNI timing. Absence of the ConfigMap, or of a key for a given
// source, means "not injected": the real check proceeds untouched, so a
// cluster that never uses this mechanism is completely unaffected by its
// existence.
type ConfigMapFaultInjector struct {
	Client        client.Client
	ConfigMapName string
	Namespace     string
}

func (f ConfigMapFaultInjector) IsUnavailable(ctx context.Context, sourceType trustv1alpha1.SourceType) (bool, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Name: f.ConfigMapName, Namespace: f.Namespace}
	if err := f.Client.Get(ctx, key, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	_, unavailable := cm.Data[string(sourceType)]
	return unavailable, nil
}
