package collector

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ConfigMapRevocationRegistry is the production RevocationRegistry: a
// cluster admin (or, in Phase 3's fault bench, an injected fault) revokes an
// identity by adding its exact string as a key in this ConfigMap's Data.
// The value is free-form (a reason/timestamp for audit purposes) and is not
// interpreted.
type ConfigMapRevocationRegistry struct {
	Client         client.Client
	ConfigMapName  string
	Namespace      string
}

func (r ConfigMapRevocationRegistry) IsRevoked(ctx context.Context, identity string) (bool, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Name: r.ConfigMapName, Namespace: r.Namespace}
	if err := r.Client.Get(ctx, key, &cm); err != nil {
		return false, err
	}
	_, revoked := cm.Data[identity]
	return revoked, nil
}
