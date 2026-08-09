package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ConfigMapRevocationRegistry is the production RevocationRegistry: a
// cluster admin (or, in Phase 3's fault bench, an injected fault) revokes an
// identity by adding it to this ConfigMap.
//
// The key is sha256(identity) in hex, not the identity string itself — a
// real, live-cluster test (bench F05/F06, FAILURES.md F-2026-08-09-02)
// found that Kubernetes rejects ConfigMap keys outside
// `[-._a-zA-Z0-9]+`, which a real Sigstore identity (a URL, containing
// `://` and `/`) always violates. The value holds the real identity
// string (for human auditability when inspecting the ConfigMap directly),
// keyed by its hash so Kubernetes accepts it.
type ConfigMapRevocationRegistry struct {
	Client        client.Client
	ConfigMapName string
	Namespace     string
}

// IdentityKey maps an arbitrary identity string to a Kubernetes-safe
// ConfigMap key. Exported so callers writing to the registry (the fault
// bench, or a real admin's tooling) compute the same key this package
// reads.
func IdentityKey(identity string) string {
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

func (r ConfigMapRevocationRegistry) IsRevoked(ctx context.Context, identity string) (bool, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Name: r.ConfigMapName, Namespace: r.Namespace}
	if err := r.Client.Get(ctx, key, &cm); err != nil {
		return false, err
	}
	_, revoked := cm.Data[IdentityKey(identity)]
	return revoked, nil
}

// ConfigMapBuilderAllowlist is the production BuilderAllowlist (F07): the
// inverse polarity of ConfigMapRevocationRegistry — presence of a builder
// ID's key means it IS allowed, not revoked. Same Kubernetes key-charset
// constraint applies (a builder ID is typically a URI), so entries are
// keyed by IdentityKey too.
type ConfigMapBuilderAllowlist struct {
	Client        client.Client
	ConfigMapName string
	Namespace     string
}

func (r ConfigMapBuilderAllowlist) IsAllowed(ctx context.Context, builderID string) (bool, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Name: r.ConfigMapName, Namespace: r.Namespace}
	if err := r.Client.Get(ctx, key, &cm); err != nil {
		return false, err
	}
	_, allowed := cm.Data[IdentityKey(builderID)]
	return allowed, nil
}

// ConfigMapForbiddenPackageRegistry is the production ForbiddenPackageRegistry
// (F10): keyed by IdentityKey(package name) — package names in some
// ecosystems (npm scoped packages like "@babel/traverse") contain
// characters Kubernetes ConfigMap keys reject, the same real constraint
// found for identities (FAILURES.md F-2026-08-09-02). Matching is by
// package name only, not name+version: "forbidden dependency" as a policy
// concept is normally about a package being untrusted at all, not one
// specific version of it.
type ConfigMapForbiddenPackageRegistry struct {
	Client        client.Client
	ConfigMapName string
	Namespace     string
}

func (r ConfigMapForbiddenPackageRegistry) IsForbidden(ctx context.Context, pkg Package) (bool, error) {
	var cm corev1.ConfigMap
	key := types.NamespacedName{Name: r.ConfigMapName, Namespace: r.Namespace}
	if err := r.Client.Get(ctx, key, &cm); err != nil {
		return false, err
	}
	_, forbidden := cm.Data[IdentityKey(pkg.Name)]
	return forbidden, nil
}
