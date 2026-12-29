// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/policy"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

type control struct {
	client.Client
	backend, run, a, b, gate, bench string
	key                             ed25519.PublicKey
	clock                           func() time.Time
}

func (c *control) valid() bool {
	return (c.backend == "R" || c.backend == "E") && token.MatchString(c.run) && len(c.key) == 32 &&
		digestRE.MatchString(c.a) && digestRE.MatchString(c.b) && digestRE.MatchString(c.gate) && digestRE.MatchString(c.bench) && c.a != c.b
}

type binding struct{ Backend, AssessmentUID, WorkloadUID, Image, SpecHash, ServiceUID, Run, RuleUID, Side string }
type record struct {
	Binding                          binding
	Generation                       uint64
	Version                          int64
	Issued, Decided, Expires         time.Time
	State                            v.TrustState
	Withdrawn, DrainUntil, Isolation string
	Proof                            envelope
}

func (r record) data(op string) map[string]string {
	return map[string]string{"assessmentUID": r.Binding.AssessmentUID, "workloadUID": r.Binding.WorkloadUID, "image": r.Binding.Image, "backend": r.Binding.Backend,
		"generation": strconv.FormatUint(r.Generation, 10), "state": string(r.State), "decidedAt": stamp(r.Decided), "expiresAt": stamp(r.Expires),
		"withdrawnAt": r.Withdrawn, "drainUntil": r.DrainUntil, "isolation": r.Isolation, "operational": op}
}
func (r record) labels() map[string]string {
	return map[string]string{label: r.Binding.Side, "trg31.io/assessment": r.Binding.AssessmentUID, "trg31.io/workload": r.Binding.WorkloadUID, "trg31.io/manager": "controller31"}
}
func key(name string) client.ObjectKey { return client.ObjectKey{Name: name, Namespace: namespace} }
func anchor(s string) string           { return "trg31-anchor-" + s }
func channel(s string) string          { return "trg31-decision-" + s }
func live(o client.Object) bool {
	return o.GetNamespace() == namespace && o.GetUID() != "" && o.GetResourceVersion() != "" && o.GetDeletionTimestamp() == nil
}

type snapshot struct {
	ata               v.ArtifactTrustAssessment
	dep               app.Deployment
	svc               core.Service
	src, journal, out core.ConfigMap
	envelope          envelope
	rule              rule
	bind              binding
	old               record
}

func scoped(s *m.LabelSelector, side string) bool {
	return s != nil && s.MatchLabels[label] == side && len(s.MatchExpressions) == 0
}
func (c *control) read(ctx context.Context, side string) (*snapshot, error) {
	f := new(snapshot)
	for _, z := range []struct {
		name string
		o    client.Object
	}{{authority, &f.src}, {side, &f.ata}, {side, &f.dep}, {side + "-validation", &f.svc}} {
		if err := c.Get(ctx, key(z.name), z.o); err != nil {
			return nil, err
		}
		if !live(z.o) {
			return nil, reject
		}
	}
	f.envelope = envelope{f.src.Data["payload"], f.src.Data["signature"]}
	input, err := f.envelope.verify(c.key)
	if err != nil || len(f.src.Data) != 2 || input.Scope.Blue.Image != c.a || input.Scope.Green.Image != c.b || input.Scope.Run != c.run {
		return nil, reject
	}
	f.rule = input
	s, d, svc := f.ata.Spec, f.dep.Spec, f.svc.Spec
	id := input.Scope.subject(side)
	if id.Deployment != string(f.dep.UID) || id.Assessment != string(f.ata.UID) || id.Service != string(f.svc.UID) ||
		f.ata.Generation < 1 || s.ArtifactRef != id.Image || s.Workload != (v.WorkloadRef{Kind: "Deployment", Name: side, Namespace: namespace}) ||
		len(s.Sources) != 1 || s.Sources[0].Type != v.SourceTypeControlledEvidence || s.Sources[0].DegradedCeiling.Duration != ttl || s.Sources[0].UntrustedCeiling.Duration != 2*ttl ||
		s.EnforcementPolicy.OnRevoked != v.ActionQuarantine || !scoped(d.Selector, side) || d.Template.Labels[label] != side || d.Replicas == nil ||
		!c.checkSpec(side, d.Template.Spec) || svc.Selector[label] != side || len(svc.Ports) != 1 || svc.Ports[0].Port != 443 || svc.Ports[0].TargetPort.IntVal != 8443 ||
		svc.Ports[0].Protocol != core.ProtocolTCP || svc.Type != core.ServiceTypeClusterIP || svc.ExternalName != "" || svc.PublishNotReadyAddresses {
		return nil, reject
	}
	for k, x := range svc.Selector {
		if d.Template.Labels[k] != x {
			return nil, reject
		}
	}
	f.bind = binding{c.backend, id.Assessment, id.Deployment, id.Image, hash([]any{input.Scope, d.Template, d.Selector, svc, s}), id.Service, c.run, string(f.src.UID), side}
	for _, z := range []struct {
		name string
		cm   *core.ConfigMap
	}{{anchor(side), &f.journal}, {channel(side), &f.out}} {
		err := c.Get(ctx, key(z.name), z.cm)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !live(z.cm) || len(z.cm.OwnerReferences) != 0 || !reflect.DeepEqual(z.cm.Labels, (record{Binding: f.bind}).labels()) {
			return nil, reject
		}
	}
	if f.journal.ResourceVersion == "" {
		if f.out.ResourceVersion != "" || f.ata.Status.ObservedGeneration != 0 || f.ata.Status.TrustState != "" || *d.Replicas != 0 {
			return nil, reject
		}
		return f, nil
	}
	if len(f.journal.Data) != 1 || strict([]byte(f.journal.Data["record"]), &f.old) != nil || f.old.Binding != f.bind {
		return nil, reject
	}
	old := f.old
	prior, err := old.Proof.verify(c.key)
	if err != nil || prior.Scope != input.Scope || prior.Generation != old.Generation || old.Version != int64(prior.Generation) || !prior.Issued.Equal(old.Issued) ||
		old.Decided.Before(old.Issued) || !old.Expires.After(old.Decided) || old.Expires.Sub(old.Decided) > ttl {
		return nil, reject
	}
	if side == blue && prior.Mode != "prepare" {
		revoked, e := time.Parse(time.RFC3339Nano, old.Withdrawn)
		end, e2 := time.Parse(time.RFC3339Nano, old.DrainUntil)
		if old.State != v.TrustStateRevoked || e != nil || e2 != nil || revoked.After(old.Decided) || end.Before(revoked) || end.Sub(revoked) > drainMax ||
			(old.Isolation != "full" && !(old.Isolation == "drain" && prior.Mode == "drain")) {
			return nil, reject
		}
	} else if old.State != v.TrustStateTrusted || old.Isolation != "open" || old.Withdrawn != "" || old.DrainUntil != "" || !old.Expires.Equal(prior.Expires) {
		return nil, reject
	}
	if f.out.ResourceVersion != "" {
		g, err := strconv.ParseUint(f.out.Data["generation"], 10, 64)
		if err != nil || g == 0 || g > old.Generation || g == old.Generation && !reflect.DeepEqual(f.out.Data, old.data(f.out.Data["operational"])) {
			return nil, reject
		}
	}
	return f, nil
}
func persist(ctx context.Context, c client.Client, obj *core.ConfigMap, name string, data, labels map[string]string) error {
	if obj.ResourceVersion == "" {
		*obj = core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: name, Namespace: namespace, Labels: labels}, Data: data}
		return c.Create(ctx, obj)
	}
	if reflect.DeepEqual(data, obj.Data) {
		return nil
	}
	obj.Data = data
	return c.Update(ctx, obj)
}
func (c *control) next(f *snapshot, now time.Time) (record, error) {
	input, old := f.rule, f.old
	revoke := f.bind.Side == blue && input.Mode != "prepare"
	if old.State == v.TrustStateRevoked {
		// Terminal in this run. Neither a fresh prepare nor another drain
		// request can reset the initial timestamp or extend its deadline.
		if !revoke || old.Isolation == "full" || input.Mode != "full" || input.Generation <= old.Generation {
			return old, nil
		}
	}
	if input.Generation < old.Generation || input.Issued.After(now) || old.Decided.After(now) {
		return record{}, reject
	}
	if input.Generation == old.Generation {
		if f.envelope != old.Proof || old.State != v.TrustStateRevoked && (!now.Before(old.Expires) || f.out.ResourceVersion == "") {
			return record{}, reject
		}
		return old, nil
	}
	if !revoke && !input.Expires.After(now) {
		return record{}, reject
	}
	src := trust.NewSource(trust.SourceID(v.SourceTypeControlledEvidence))
	value := trust.Trusted
	if revoke {
		value = trust.Revoked
	}
	src.RecordSuccess(trust.Evidence{Verdict: value, Timestamp: input.Issued})
	obs := src.Appraise(now, trust.StalenessPolicy{DegradedCeiling: ttl, UntrustedCeiling: 2 * ttl})
	verdict, _ := trust.CompositeWithExplanation([]trust.Observation{obs})
	if revoke && verdict == trust.Untrusted {
		// Stale explicit withdrawals still prohibit access. No lease or
		// drainage privilege may be recovered from stale evidence.
		verdict = trust.Revoked
	}
	action, has := policy.Decide(verdict, f.ata.Spec.EnforcementPolicy)
	if revoke && (!has || action != v.ActionQuarantine) || !revoke && verdict != trust.Trusted {
		return record{}, reject
	}
	x := record{Binding: f.bind, Generation: input.Generation, Version: int64(input.Generation), Issued: input.Issued,
		Decided: now, Expires: input.Expires, Proof: f.envelope, State: v.TrustState(verdict.String()), Isolation: "open"}
	if revoke {
		x.Expires = now.Add(ttl)
		x.Isolation = "full"
		x.Withdrawn, x.DrainUntil = stamp(now), stamp(now)
		if old.State == v.TrustStateRevoked {
			x.Withdrawn, x.DrainUntil = old.Withdrawn, old.DrainUntil
		} else if input.Mode == "drain" && input.Scope.DrainAllowed && input.Expires.After(now) && old.State == v.TrustStateTrusted && old.Expires.After(now) &&
			reflect.DeepEqual(f.out.Data, old.data("applied")) && confirmed(f, old) {
			x.Isolation = "drain"
			x.DrainUntil = stamp(now.Add(drainMax))
		}
	}
	return x, nil
}
func confirmed(f *snapshot, r record) bool {
	a := f.ata
	cond := meta.FindStatusCondition(a.Status.Conditions, "TRG31Applied")
	return cond != nil && cond.Status == m.ConditionTrue && a.Status.ObservedGeneration == a.Generation && cond.ObservedGeneration == a.Generation &&
		a.Status.TrustState == r.State && cond.Message == fmt.Sprintf("generation=%d operational=applied", r.Generation)
}

type bracket struct{ MonoLo, UTC, MonoHi int64 }

func clock() bracket {
	var a, b unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &a) != nil {
		panic("clock")
	}
	t := time.Now().UnixNano()
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &b) != nil {
		panic("clock")
	}
	return bracket{a.Nano(), t, b.Nano()}
}
func (c *control) step(ctx context.Context, side string) error {
	f, err := c.read(ctx, side)
	if err != nil {
		return err
	}
	before := clock()
	x, err := c.next(f, time.Unix(0, before.UTC).UTC())
	if err != nil {
		return err
	}
	if x.Generation != f.old.Generation {
		raw, _ := json.Marshal(x)
		err = persist(ctx, c.Client, &f.journal, anchor(side), map[string]string{"record": string(raw)}, x.labels())
		after := clock()
		event := map[string]any{"event": "anchor_commit", "run": c.run, "backend": c.backend, "side": side, "generation": x.Generation,
			"state": x.State, "isolation": x.Isolation, "before": before, "after": after, "ack": err == nil, "anchor_uid": f.journal.UID,
			"anchor_rv": f.journal.ResourceVersion, "assessment_uid": x.Binding.AssessmentUID, "workload_uid": x.Binding.WorkloadUID, "image": x.Binding.Image,
			"withdrawnAt": x.Withdrawn, "drainUntil": x.DrainUntil, "signed_payload_hash": hash(f.envelope)}
		if json.NewEncoder(os.Stdout).Encode(event) != nil {
			return errors.New("trace output")
		}
		if err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(f.out.Data, x.data("applied")) {
		if err = persist(ctx, c.Client, &f.out, channel(side), x.data("pending"), x.labels()); err != nil {
			return err
		}
		if err = persist(ctx, c.Client, &f.out, channel(side), x.data("applied"), x.labels()); err != nil {
			return err
		}
	}
	if confirmed(f, x) {
		return nil
	}
	a := &f.ata
	prev := a.Status.TrustState
	if prev == "" {
		prev = v.TrustStateUnknown
	}
	action := v.EnforcementAction("")
	if x.State == v.TrustStateRevoked {
		action = v.ActionQuarantine
	}
	age := m.Duration{Duration: x.Decided.Sub(x.Issued)}
	if prev != x.State {
		a.Status.LastTransition = &v.TransitionRecord{From: prev, To: x.State, BindingSource: v.SourceTypeControlledEvidence,
			BindingEvidenceAge: age, Timestamp: m.NewTime(x.Decided), EnforcementAction: action}
	}
	a.Status.ObservedGeneration = a.Generation
	a.Status.TrustState = x.State
	a.Status.LastWorkloadGeneration = f.dep.Generation
	a.Status.CurrentEnforcementAction = action
	a.Status.SourceStates = []v.SourceStatus{{Type: v.SourceTypeControlledEvidence, Observed: true, State: v.ChainStateValue(x.State),
		LastCheckedAt: m.NewTime(x.Decided), EvidenceAge: age, EvidenceTimestamp: m.NewTime(x.Issued)}}
	meta.SetStatusCondition(&a.Status.Conditions, m.Condition{Type: "TRG31Applied", Status: m.ConditionTrue, ObservedGeneration: a.Generation, Reason: "DecisionPublished",
		Message: fmt.Sprintf("generation=%d operational=applied", x.Generation)})
	return c.Status().Update(ctx, a)
}
