// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"strings"
	"sync/atomic"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Both GETs are direct and share the existing global HTTP limiter. Neither
// result is inspected until both return. Lists of ReplicaSets followed by
// Pods, post-eviction GETs, writes and evidence checks remain ordered.
func prPair(a, b func() error) (error, error) {
	done := make(chan error, 1)
	go func() { done <- a() }()
	e := b()
	return <-done, e
}
func (c *control31) prSubject(ctx context.Context, f *frame31) error {
	a, b := prPair(func() error { return c.Get(ctx, c.key(c.name), &f.ata) },
		func() error { return c.Get(ctx, c.key(c.work), &f.dep) })
	return errors.Join(a, b)
}
func (c *control31) prChannels(ctx context.Context, f *frame31) error {
	get := func(key string, o *core.ConfigMap) error {
		e := c.Get(ctx, c.key(key), o)
		if apierrors.IsNotFound(e) {
			return nil
		}
		if e != nil {
			return e
		}
		if o.UID == "" || o.ResourceVersion == "" || o.DeletionTimestamp != nil ||
			!reflect.DeepEqual(o.Labels, c.labels(f)) || len(o.OwnerReferences) != 0 {
			return errors.New("foreign ConfigMap")
		}
		return nil
	}
	a, b := prPair(func() error { return get(anchor31, &f.anchor) }, func() error { return get(channel31, &f.public) })
	return errors.Join(a, b)
}

type prCodeKey struct{}
type prStatus struct{ code atomic.Int64 }

var prMismatch = errors.New("channel acknowledgement mismatch")

func (c *control31) prWrite(ctx context.Context, f *frame31, cm *core.ConfigMap, name string, data map[string]string, create bool) error {
	call := func(ctx context.Context) error {
		if create {
			return c.Create(ctx, cm)
		}
		return c.Update(ctx, cm)
	}
	if name != channel31 || c.verifyTarget == nil {
		return call(ctx)
	}
	id, _ := ctx.Value(dispatchID{}).(string)
	expected := maps.Clone(data)
	if id == "" || cm.Name != c.p3name(channel31) || cm.Namespace != fixNS || cm.Namespace != c.ns ||
		!reflect.DeepEqual(cm.Data, expected) || !reflect.DeepEqual(expected, f.desired.data(expected["operational"])) {
		return prMismatch
	}
	oldUID, oldRV := cm.UID, cm.ResourceVersion
	if !create && (oldUID == "" || oldRV == "") {
		return prMismatch
	}
	status := &prStatus{}
	method, want := "PUT", int64(200)
	if create {
		method, want = "POST", 201
	}
	ctx = context.WithValue(ctx, prCodeKey{}, status)
	before := stampMany()
	e := call(ctx)
	after := stampMany()
	code := status.code.Load()
	if e == nil && (code != want || before == nil || after == nil || before["hi_ns"] > after["lo_ns"] ||
		cm.UID == "" || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil || len(cm.OwnerReferences) != 0 ||
		!reflect.DeepEqual(cm.Labels, c.labels(f)) || cm.Name != c.p3name(channel31) || cm.Namespace != c.ns ||
		(!create && cm.UID != oldUID) || cm.ResourceVersion == oldRV ||
		!reflect.DeepEqual(cm.Data, expected) || len(cm.BinaryData) > 0) {
		e = prMismatch
	}
	// Never print server-provided data on a failed or foreign acknowledgement.
	if e != nil {
		expected = nil
	}
	emitMany("confirm", map[string]any{"slot": c.index, "request_id": id, "method": method,
		"before": before, "after": after, "confirmed": e == nil, "code": code, "reason": prReason(e),
		"name": c.p3name(channel31), "uid": cm.UID, "rv": cm.ResourceVersion, "data": expected})
	return e
}

type prFailure struct {
	stage string
	err   error
}

func (e *prFailure) Error() string { return e.err.Error() }
func (e *prFailure) Unwrap() error { return e.err }
func prStage(stage string, e error) error {
	if e == nil {
		return nil
	}
	var prior *prFailure
	if errors.As(e, &prior) {
		return e
	}
	return &prFailure{stage, e}
}
func prWhere(e error) string {
	var f *prFailure
	if errors.As(e, &f) {
		return f.stage
	}
	if e == nil {
		return "complete"
	}
	return "reconcile"
}
func prReason(e error) string {
	if e == nil {
		return "ok"
	}
	if errors.Is(e, prMismatch) {
		return "channel_mismatch"
	}
	if errors.Is(e, pcIncomplete) {
		return "eviction_incomplete"
	}
	for _, s := range []string{"termination or replacement still visible", "foreign or drifted ReplicaSet",
		"foreign or drifted Pod", "scale not confirmed", "policy UID changed", "identity changed before enforcement",
		"foreign ConfigMap", "channel diverged", "anchor or clock mismatch", "stale or absent proof, denial retained"} {
		if strings.Contains(e.Error(), s) {
			return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(s), ",", ""), " ", "_")
		}
	}
	return errorKind(e)
}

func (c *control31) prCreateFirst(f *frame31, allow bool, want client.Object, pin string) bool {
	return !allow && c.verifyTarget != nil && c.ns == fixNS && c.backend == "B" && pin == "trg31.io/np-uid" &&
		f.desired.State == "REVOKED" && f.desired.Action == "evict" && f.anchor.Annotations[pin] == "" &&
		f.public.UID != "" && f.public.ResourceVersion != "" && reflect.DeepEqual(f.public.Data, f.desired.data("pending")) &&
		want.GetName() == "trustgap-quarantine-"+c.work && want.GetNamespace() == fixNS && want.GetGenerateName() == ""
}
