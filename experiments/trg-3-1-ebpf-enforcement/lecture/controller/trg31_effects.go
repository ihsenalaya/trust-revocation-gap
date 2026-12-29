// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"reflect"

	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	u "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

// Revalidate the actual chain. Neither the digest nor a label identifies a Pod.
func (c *control31) targets(ctx context.Context, f *frame31) ([]core.Pod, error) {
	var sets apps.ReplicaSetList
	var pods core.PodList
	if err := c.List(ctx, &sets, client.InNamespace(c.ns)); err != nil {
		return nil, err
	}
	if err := c.List(ctx, &pods, client.InNamespace(c.ns)); err != nil {
		return nil, err
	}
	sel, err := m.LabelSelectorAsSelector(f.dep.Spec.Selector)
	if err != nil {
		return nil, err
	}
	ids := map[types.UID]string{}
	for i := range sets.Items {
		rs := &sets.Items[i]
		ref := m.GetControllerOf(rs)
		selected := rs.Spec.Template.Labels[target31] == c.work
		if !selected && (ref == nil || ref.UID != f.dep.UID) {
			continue
		}
		rsSelector, selectorErr := m.LabelSelectorAsSelector(rs.Spec.Selector)
		if selectorErr != nil || rs.Spec.Selector == nil || rs.Spec.Selector.MatchLabels[target31] != c.work || !rsSelector.Matches(labels.Set(rs.Spec.Template.Labels)) || len(rs.OwnerReferences) != 1 || ref == nil || ref.UID != f.dep.UID || ref.Kind != "Deployment" || ref.APIVersion != "apps/v1" || ref.Name != c.work || rs.UID == "" || !sel.Matches(labels.Set(rs.Spec.Template.Labels)) || !c.podSpec(rs.Spec.Template.Spec) {
			return nil, errors.New("foreign or drifted ReplicaSet")
		}
		ids[rs.UID] = rs.Name
	}
	var result []core.Pod
	for i := range pods.Items {
		p := &pods.Items[i]
		ref := m.GetControllerOf(p)
		if p.Labels[target31] != c.work && (ref == nil || ids[ref.UID] == "") {
			continue
		}
		if len(p.OwnerReferences) != 1 || ref == nil || ref.Kind != "ReplicaSet" || ref.APIVersion != "apps/v1" || ids[ref.UID] == "" || ids[ref.UID] != ref.Name || p.UID == "" || p.ResourceVersion == "" || !sel.Matches(labels.Set(p.Labels)) || !c.podSpec(p.Spec) {
			return nil, errors.New("foreign or drifted Pod")
		}
		result = append(result, *p)
	}
	return result, nil
}
func (c *control31) enforce(ctx context.Context, f *frame31) error {
	// The network fetch may have taken seconds. Re-read all identity
	// fences before any release, policy mutation, scale-down or eviction.
	var current frame31
	if err := c.load(ctx, &current); err != nil {
		return err
	}
	if current.anchor.ResourceVersion != f.anchor.ResourceVersion || current.public.ResourceVersion != f.public.ResourceVersion || current.ata.Generation != f.ata.Generation || current.dep.UID != f.dep.UID || current.ata.UID != f.ata.UID {
		return errors.New("identity changed before enforcement")
	}
	f.dep = current.dep
	pods, err := c.targets(ctx, f)
	if err != nil {
		return err
	}
	allow := f.desired.State == v.TrustStateTrusted
	if allow && !c.clock().Before(f.desired.Expires) {
		return errors.New("expired before release")
	}
	if !allow && f.desired.Action != v.ActionEvict && f.desired.Action != v.ActionQuarantine {
		return errors.New("unsupported action")
	}
	npErr := c.network(ctx, f, allow)
	var cnErr, evErr error
	if c.cilium {
		cnErr = c.ciliumPolicy(ctx, f, allow)
	}
	if f.desired.Action == v.ActionEvict {
		evErr = c.evict(ctx, f, pods)
	}
	return errors.Join(npErr, cnErr, evErr)
}
func (c *control31) evict(ctx context.Context, f *frame31, pods []core.Pod) error {
	d := &f.dep
	if *d.Spec.Replicas != 0 || len(pods) > 0 || d.Annotations["trustgap.io/evict-scaled-to-zero"] != "true" {
		if err := c.pending(ctx, f); err != nil {
			return err
		}
	}
	if *d.Spec.Replicas != 0 || d.Annotations["trustgap.io/evict-scaled-to-zero"] != "true" {
		base := d.DeepCopy()
		zero := int32(0)
		d.Spec.Replicas = &zero
		if d.Annotations == nil {
			d.Annotations = map[string]string{}
		}
		d.Annotations["trustgap.io/evict-scaled-to-zero"] = "true"
		if err := c.Patch(ctx, d, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	}
	var observed apps.Deployment
	if err := c.Get(ctx, c.key(c.work), &observed); err != nil {
		return err
	}
	if observed.UID != d.UID || observed.Spec.Replicas == nil || *observed.Spec.Replicas != 0 || observed.DeletionTimestamp != nil || !reflect.DeepEqual(observed.Spec.Selector, d.Spec.Selector) || !reflect.DeepEqual(observed.Spec.Template, d.Spec.Template) {
		return errors.New("scale not confirmed")
	}
	var errs []error
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		ev := &policyv1.Eviction{ObjectMeta: m.ObjectMeta{Name: p.Name, Namespace: p.Namespace}, DeleteOptions: &m.DeleteOptions{Preconditions: &m.Preconditions{UID: &p.UID, ResourceVersion: &p.ResourceVersion}}}
		if err := c.SubResource("eviction").Create(ctx, p, ev); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	left, err := c.targets(ctx, f)
	if err != nil {
		errs = append(errs, err)
	}
	if len(left) > 0 {
		errs = append(errs, errors.New("termination or replacement still visible"))
	}
	return errors.Join(errs...)
}
func (c *control31) metadata(f *frame31, name string) m.ObjectMeta {
	yes := true
	return m.ObjectMeta{Namespace: c.ns, Name: name, Labels: c.labels(f), OwnerReferences: []m.OwnerReference{{APIVersion: "trust.trustgap.io/v1alpha1", Kind: "ArtifactTrustAssessment", Name: c.name, UID: f.ata.UID, Controller: &yes}}}
}
func (c *control31) owned(f *frame31, obj client.Object) bool {
	return obj.GetUID() != "" && obj.GetResourceVersion() != "" && obj.GetDeletionTimestamp() == nil && reflect.DeepEqual(obj.GetOwnerReferences(), c.metadata(f, obj.GetName()).OwnerReferences) && reflect.DeepEqual(obj.GetLabels(), c.labels(f))
}

// The GET on AlreadyExists and after write is intentional. A successful
// API round trip does not demonstrate datapath enforcement.
func (c *control31) policy(ctx context.Context, f *frame31, allow bool, want client.Object, empty func() client.Object, match func(client.Object) bool, repair func(client.Object)) error {
	key := client.ObjectKeyFromObject(want)
	pin := "trg31.io/np-uid"
	if _, cnp := want.(*u.Unstructured); cnp {
		pin = "trg31.io/cnp-uid"
	}
	var created types.UID
	setUID := func(uid string) error {
		cm := f.anchor.DeepCopy()
		if cm.Annotations == nil {
			cm.Annotations = map[string]string{}
		}
		cm.Annotations[pin] = uid
		if err := c.Update(ctx, cm); err != nil {
			return err
		}
		f.anchor = *cm
		return nil
	}
	for pass := 0; pass < 3; pass++ {
		got := empty()
		err := c.Get(ctx, key, got)
		if apierrors.IsNotFound(err) {
			if allow {
				return nil
			}
			if pass != 0 {
				return errors.New("policy disappeared")
			}
			if err = c.pending(ctx, f); err != nil {
				return err
			}
			if f.anchor.Annotations[pin] != "" {
				if err = setUID(""); err != nil {
					return err
				}
			}
			err = c.Create(ctx, want)
			if err != nil && !apierrors.IsAlreadyExists(err) {
				return err
			}
			if err == nil {
				created = want.GetUID()
			}
			continue
		}
		if err != nil {
			return err
		}
		if !c.owned(f, got) {
			return errors.New("foreign or terminating policy")
		}
		if created != "" && created != got.GetUID() {
			return errors.New("policy replaced during creation")
		}
		known := f.anchor.Annotations[pin]
		if known != "" && known != string(got.GetUID()) {
			return errors.New("policy UID changed")
		}
		if known == "" {
			// A prior create may have succeeded before its response was lost.
			// Re-attach only an exact, owned, matching denial on the deny path.
			if allow || !match(got) {
				return errors.New("unbound policy")
			}
			if err := setUID(string(got.GetUID())); err != nil {
				return err
			}
		}
		if !match(got) {
			if allow || pass == 2 {
				return errors.New("policy drift not resolved")
			}
			if err = c.pending(ctx, f); err != nil {
				return err
			}
			repair(got)
			if err := c.Update(ctx, got); err != nil {
				return err
			}
			continue
		}
		if !allow {
			return nil
		}
		if pass != 0 || !c.clock().Before(f.desired.Expires) {
			return errors.New("release unconfirmed or decision expired")
		}
		if err = c.pending(ctx, f); err != nil {
			return err
		}
		uid, rv := got.GetUID(), got.GetResourceVersion()
		if err = c.Delete(ctx, got, client.Preconditions{UID: &uid, ResourceVersion: &rv}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return errors.New("policy verification exhausted")
}
func (c *control31) network(ctx context.Context, f *frame31, allow bool) error {
	spec := netv1.NetworkPolicySpec{PodSelector: m.LabelSelector{MatchLabels: map[string]string{target31: c.work}}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress, netv1.PolicyTypeEgress}}
	want := &netv1.NetworkPolicy{ObjectMeta: c.metadata(f, "trustgap-quarantine-"+c.work), Spec: *spec.DeepCopy()}
	return c.policy(ctx, f, allow, want, func() client.Object { return &netv1.NetworkPolicy{} }, func(o client.Object) bool { return reflect.DeepEqual(o.(*netv1.NetworkPolicy).Spec, spec) }, func(o client.Object) { o.(*netv1.NetworkPolicy).Spec = spec })
}
func (c *control31) ciliumPolicy(ctx context.Context, f *frame31, allow bool) error {
	empty := func() client.Object {
		o := &u.Unstructured{}
		o.SetAPIVersion("cilium.io/v2")
		o.SetKind("CiliumNetworkPolicy")
		return o
	}
	spec := map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{target31: c.work}},
		"ingressDeny":      []any{map[string]any{"fromEntities": []any{"all"}}},
		"egressDeny":       []any{map[string]any{"toEntities": []any{"all"}}},
	}
	repair := func(obj client.Object) {
		o := obj.(*u.Unstructured)
		delete(o.Object, "specs")
		_ = u.SetNestedMap(o.Object, spec, "spec")
	}
	want := empty()
	md := c.metadata(f, "trg31-deny-"+c.work)
	want.SetNamespace(c.ns)
	want.SetName(md.Name)
	want.SetLabels(md.Labels)
	want.SetOwnerReferences(md.OwnerReferences)
	repair(want)
	match := func(o client.Object) bool {
		raw := o.(*u.Unstructured).Object
		_, extra := raw["specs"]
		return !extra && reflect.DeepEqual(raw["spec"], spec)
	}
	return c.policy(ctx, f, allow, want, empty, match, repair)
}
