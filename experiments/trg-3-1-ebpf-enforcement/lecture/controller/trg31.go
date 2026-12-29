// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"time"

	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/policy"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/trust"
)

const (
	target31  = "trg31.io/target"
	anchor31  = "trg31-anchor"
	channel31 = "trg31-decision"
	lease31   = 12 * time.Second
)

type control31 struct {
	client.Client
	backend, ns, name, work, image string
	cilium                         bool
	clock                          func() time.Time
	http                           collector.HTTPDoer
}

func backend31() string { return os.Getenv("TRG31_BACKEND") }
func setup31(mgr ctrl.Manager, mode string, workers int) error {
	c := &control31{backend: mode, ns: os.Getenv("TRG31_NAMESPACE"), name: os.Getenv("TRG31_ASSESSMENT"), work: os.Getenv("TRG31_WORKLOAD"), image: os.Getenv("TRG31_IMAGE"), cilium: os.Getenv("TRG31_CILIUM") == "1", clock: time.Now, http: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if (mode != "B" && mode != "C") || workers != 1 || len(validation.IsDNS1123Label(c.ns))+len(validation.IsDNS1123Label(c.work))+len(validation.IsDNS1123Subdomain(c.name)) > 0 || !regexp.MustCompile("^[^@[:space:]]+@sha256:[0-9a-f]{64}$").MatchString(c.image) {
		return errors.New("invalid TRG31 identity or worker count")
	}
	switch os.Getenv("TRG31_CILIUM") {
	case "", "0", "1":
	default:
		return errors.New("invalid Cilium setting")
	}
	cfg := rest.CopyConfig(mgr.GetConfig())
	cfg.Timeout = 3 * time.Second
	cfg.QPS = 40
	cfg.Burst = 60
	direct, err := client.New(cfg, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return err
	}
	c.Client = direct
	return mgr.Add(manager.RunnableFunc(c.run))
}
func retry31(prev time.Duration, err error) time.Duration {
	if err == nil {
		return time.Second
	}
	return min(4*time.Second, max(250*time.Millisecond, prev*2))
}
func (c *control31) run(ctx context.Context) error {
	var delay, backoff time.Duration
	failures31.WithLabelValues(c.backend).Add(0)
	for ctx.Err() == nil {
		queue31.WithLabelValues(c.backend).Set(0)
		start := time.Now()
		sub, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := c.step(sub)
		cancel()
		duration31.WithLabelValues(c.backend).Observe(time.Since(start).Seconds())
		delay = retry31(backoff, err)
		backoff = delay
		if err == nil {
			backoff = 0
		}
		if err != nil {
			failures31.WithLabelValues(c.backend).Inc()
			ctrl.LoggerFrom(ctx).Error(err, "TRG31 retry", "after", delay.String())
		}
		queue31.WithLabelValues(c.backend).Set(1)
		backoff31.WithLabelValues(c.backend).Set(backoff.Seconds())
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}
func (c *control31) key(name string) client.ObjectKey {
	return client.ObjectKey{Namespace: c.ns, Name: name}
}

type binding31 struct{ Backend, AssessmentUID, WorkloadUID, Image, SpecHash string }
type record31 struct {
	Binding                  binding31
	Generation               uint64
	Version                  int64
	Issued, Decided, Expires time.Time
	Digest, KeyPin           string
	State                    v.TrustState
	Action                   v.EnforcementAction
}
type frame31 struct {
	ata             v.ArtifactTrustAssessment
	dep             app.Deployment
	anchor, public  core.ConfigMap
	before, desired record31
}

func (c *control31) labels(f *frame31) map[string]string {
	return map[string]string{target31: c.work, "trg31.io/assessment": string(f.ata.UID), "trg31.io/workload": string(f.dep.UID), "trg31.io/manager": "controller31"}
}
func hash31(obj interface{}) string {
	b, _ := json.Marshal(obj)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}
func (c *control31) podSpec(s core.PodSpec) bool {
	if len(s.Containers) != 1 || s.Containers[0].Name != "app" || s.Containers[0].Image != c.image || len(s.EphemeralContainers) > 0 {
		return false
	}
	return len(s.InitContainers) == 0 || (c.backend == "C" && len(s.InitContainers) == 1 && s.InitContainers[0].Name == "trg31-gate")
}
func (c *control31) load(ctx context.Context, f *frame31) error {
	if err := c.Get(ctx, c.key(c.name), &f.ata); err != nil {
		return err
	}
	if err := c.Get(ctx, c.key(c.work), &f.dep); err != nil {
		return err
	}
	s, d := f.ata.Spec, f.dep.Spec
	if f.ata.UID == "" || f.dep.UID == "" || f.ata.DeletionTimestamp != nil || f.dep.DeletionTimestamp != nil || s.Workload != (v.WorkloadRef{Kind: "Deployment", Namespace: c.ns, Name: c.work}) || s.ArtifactRef != c.image ||
		len(s.Sources) != 1 || s.Sources[0].Type != v.SourceTypeControlledEvidence || s.Sources[0].DegradedCeiling.Duration <= 0 || s.Sources[0].UntrustedCeiling.Duration < s.Sources[0].DegradedCeiling.Duration ||
		(s.EnforcementPolicy.OnRevoked != v.ActionEvict && s.EnforcementPolicy.OnRevoked != v.ActionQuarantine) || s.EnforcementPolicy.OnUntrusted != v.ActionQuarantine || s.EnforcementPolicy.OnDegraded != v.ActionQuarantine ||
		d.Replicas == nil || d.Selector == nil || d.Selector.MatchLabels[target31] != c.work || len(d.Selector.MatchExpressions) != 0 || !c.podSpec(d.Template.Spec) {
		return errors.New("assessment, selector or artifact mismatch")
	}
	for key, x := range d.Selector.MatchLabels {
		if y, ok := d.Template.Labels[key]; !ok || y != x {
			return errors.New("template selector mismatch")
		}
	}
	binding := binding31{c.backend, string(f.ata.UID), string(f.dep.UID), c.image, hash31([]interface{}{s, d.Selector, d.Template, c.cilium})}
	for _, item := range []struct {
		name string
		cm   *core.ConfigMap
	}{{anchor31, &f.anchor}, {channel31, &f.public}} {
		err := c.Get(ctx, c.key(item.name), item.cm)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return err
		}
		if item.cm.ResourceVersion == "" || item.cm.DeletionTimestamp != nil || !reflect.DeepEqual(item.cm.Labels, c.labels(f)) || len(item.cm.OwnerReferences) != 0 {
			return errors.New("foreign ConfigMap")
		}
	}
	if f.anchor.ResourceVersion == "" {
		if f.public.ResourceVersion != "" || *d.Replicas != 0 || f.ata.Status.ObservedGeneration != 0 || f.ata.Status.TrustState != "" {
			return errors.New("unsafe bootstrap")
		}
		f.before.Binding = binding
		return nil
	}
	if json.Unmarshal([]byte(f.anchor.Data["record"]), &f.before) != nil || f.before.Binding != binding || f.before.Generation == 0 || f.before.Generation == ^uint64(0) || f.before.Version < 0 || f.before.Decided.IsZero() || f.before.Decided.After(c.clock()) || f.before.Expires.Sub(f.before.Decided) > lease31 {
		return errors.New("anchor or clock mismatch")
	}
	if !f.before.valid() {
		return errors.New("incoherent stored decision")
	}
	if f.public.ResourceVersion != "" {
		switch f.public.Data["operational"] {
		case "applied", "pending", "failed":
		default:
			return errors.New("invalid operational state")
		}
		g, err := strconv.ParseUint(f.public.Data["generation"], 10, 64)
		if err != nil || g > f.before.Generation || g == 0 {
			return errors.New("channel generation mismatch")
		}
		if g == f.before.Generation && !reflect.DeepEqual(f.public.Data, f.before.data(f.public.Data["operational"])) {
			return errors.New("channel diverged")
		}
	}
	return nil
}
func (r record31) valid() bool {
	if !r.Expires.After(r.Decided) {
		return false
	}
	if r.State == v.TrustStateUnknown {
		return r.Action == v.ActionQuarantine
	}
	if r.Issued.IsZero() || r.Issued.After(r.Decided) || r.Version <= 0 || len(r.Digest) != 64 || len(r.KeyPin) != 64 {
		return false
	}
	switch r.State {
	case v.TrustStateTrusted:
		return r.Action == "" && !r.Expires.After(r.Issued.Add(lease31))
	case v.TrustStateRevoked:
		return r.Action == v.ActionEvict || r.Action == v.ActionQuarantine
	case v.TrustStateUntrusted, v.TrustStateDegraded:
		return r.Action == v.ActionQuarantine
	}
	return false
}
func (r record31) data(op string) map[string]string {
	return map[string]string{"assessmentUID": r.Binding.AssessmentUID, "workloadUID": r.Binding.WorkloadUID, "image": r.Binding.Image, "backend": r.Binding.Backend, "generation": strconv.FormatUint(r.Generation, 10), "state": string(r.State), "decidedAt": r.Decided.UTC().Format(time.RFC3339Nano), "expiresAt": r.Expires.UTC().Format(time.RFC3339Nano), "operational": op}
}

type config31 struct{ url, key string }

func (x config31) Resolve(context.Context) (string, string, error) { return x.url, x.key, nil }
func (c *control31) appraise(ctx context.Context, f *frame31) (record31, error) {
	old := f.before
	x := old
	var source core.ConfigMap
	err := c.Get(ctx, c.key(ControlledEvidenceConfigMap), &source)
	cfg := config31{source.Data["baseURL"], source.Data["trustedPublicKeyB64"]}
	var subject, digest, stamp string
	var version int64
	coll := collector.ControlledEvidenceCollector{Config: cfg, Client: c.http, OnVerified: func(sub string, ver int64, t, h string) { subject, version, stamp, digest = sub, ver, t, h }}
	var ev trust.Evidence
	if err == nil && source.DeletionTimestamp == nil && (old.KeyPin == "" || old.KeyPin == hash31(cfg.key)) {
		ev, err = coll.Collect(ctx, c.image)
	}
	now := c.clock().UTC()
	issued, te := time.Parse(time.RFC3339Nano, stamp)
	valid := err == nil && te == nil && subject == c.image && version > 0 && !issued.After(now)
	fresh := valid && version > old.Version && issued.After(old.Issued)
	same := valid && version == old.Version && digest == old.Digest && issued.Equal(old.Issued)
	// An old denial survives fetch failures and stale or contradictory responses.
	if old.State == v.TrustStateRevoked && !fresh {
		if !same {
			return old, errors.New("stale or absent proof, denial retained")
		}
		return old, nil
	}
	if same && old.State == v.TrustStateTrusted && now.Before(old.Expires) && reflect.DeepEqual(f.public.Data, old.data("applied")) {
		return old, nil
	}
	x.State = v.TrustStateUnknown
	x.Action = v.ActionQuarantine
	x.Decided = now
	x.Expires = now.Add(lease31)
	var problem error
	if fresh {
		x.Version, x.Issued, x.Digest, x.KeyPin = version, issued.UTC(), digest, hash31(cfg.key)
		spec := f.ata.Spec.Sources[0]
		ev.Timestamp = issued
		src := trust.NewSource(trust.SourceID(spec.Type))
		src.RecordSuccess(ev)
		obs := src.Appraise(now, trust.StalenessPolicy{DegradedCeiling: spec.DegradedCeiling.Duration, UntrustedCeiling: spec.UntrustedCeiling.Duration})
		composite, _ := trust.CompositeWithExplanation([]trust.Observation{obs})
		x.State = trustStateToAPI(composite)
		x.Action, _ = policy.Decide(composite, f.ata.Spec.EnforcementPolicy)
		if x.State == v.TrustStateTrusted {
			x.Expires = issued.Add(min(lease31, spec.DegradedCeiling.Duration))
			if !now.Before(x.Expires) {
				x.State = v.TrustStateUnknown
				x.Action = v.ActionQuarantine
				x.Expires = now.Add(lease31)
			}
		}
		if old.State == v.TrustStateRevoked && x.State != v.TrustStateTrusted && x.State != v.TrustStateRevoked {
			return old, errors.New("non-authorizing proof, denial retained")
		}
	} else {
		problem = errors.New("fresh authenticated evidence unavailable")
		if old.State == v.TrustStateUnknown || old.State == v.TrustStateDegraded || old.State == v.TrustStateUntrusted {
			return old, problem
		}
	}
	x.Generation++
	return x, problem
}
func (c *control31) save(ctx context.Context, f *frame31, cm *core.ConfigMap, name string, data map[string]string) (err error) {
	defer func() {
		if err == nil && name == channel31 {
			c.observed(data["operational"])
		}
	}()
	if cm.ResourceVersion == "" {
		*cm = core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: name, Namespace: c.ns, Labels: c.labels(f)}, Data: data}
		return c.Create(ctx, cm)
	}
	if reflect.DeepEqual(cm.Data, data) {
		return nil
	}
	next := cm.DeepCopy()
	next.Data = data
	if err := c.Update(ctx, next); err != nil {
		return err
	}
	*cm = *next
	return nil
}
func (c *control31) pending(ctx context.Context, f *frame31) error {
	return c.save(ctx, f, &f.public, channel31, f.desired.data("pending"))
}
func (c *control31) step(ctx context.Context) error {
	var f frame31
	if err := c.load(ctx, &f); err != nil {
		return err
	}
	x, sourceErr := c.appraise(ctx, &f)
	f.desired = x
	// The channel cannot advance past this durable high-water mark.
	if x.Generation != f.before.Generation {
		t031(c.backend, &f.ata, string(f.dep.UID), x.Generation, x.State)
		b, _ := json.Marshal(x)
		if err := c.save(ctx, &f, &f.anchor, anchor31, map[string]string{"record": string(b)}); err != nil {
			return err
		}
	}
	if !reflect.DeepEqual(f.public.Data, x.data("applied")) {
		if err := c.save(ctx, &f, &f.public, channel31, x.data("pending")); err != nil {
			return err
		}
	}
	actionErr := c.enforce(ctx, &f)
	op := "applied"
	if actionErr != nil {
		op = "failed"
	}
	if x.State == v.TrustStateTrusted && !c.clock().Before(x.Expires) {
		op = "failed"
		actionErr = errors.New("lease expired during enforcement")
	}
	if err := c.save(ctx, &f, &f.public, channel31, x.data(op)); err != nil {
		return err
	}
	statusErr := c.status(ctx, &f, op)
	return errors.Join(sourceErr, actionErr, statusErr)
}
func (c *control31) status(ctx context.Context, f *frame31, op string) error {
	a, x := &f.ata, f.desired
	old := a.DeepCopy()
	s := &a.Status
	prev := s.TrustState
	if prev == "" {
		prev = v.TrustStateUnknown
	}
	age := m.Duration{}
	s.SourceStates = nil
	if x.State != v.TrustStateUnknown {
		age.Duration = x.Decided.Sub(x.Issued)
		s.SourceStates = []v.SourceStatus{{Type: v.SourceTypeControlledEvidence, Observed: true, State: v.ChainStateValue(x.State), EvidenceTimestamp: m.NewTime(x.Issued), EvidenceAge: age, LastCheckedAt: m.NewTime(x.Decided)}}
	}
	if prev != x.State {
		s.LastTransition = &v.TransitionRecord{From: prev, To: x.State, BindingSource: v.SourceTypeControlledEvidence, BindingEvidenceAge: age, Timestamp: m.NewTime(x.Decided), EnforcementAction: x.Action}
	}
	s.TrustState = x.State
	s.CurrentEnforcementAction = x.Action
	s.LastWorkloadGeneration = f.dep.Generation
	s.ObservedGeneration = a.Generation
	cond := m.ConditionFalse
	if op == "applied" {
		cond = m.ConditionTrue
	}
	meta.SetStatusCondition(&s.Conditions, m.Condition{Type: "TRG31Applied", Status: cond, ObservedGeneration: a.Generation, Reason: "APIReconciliation", Message: fmt.Sprintf("generation=%d operational=%s", x.Generation, op)})
	if hash31(old.Status) == hash31(*s) {
		return nil
	}
	return c.Status().Update(ctx, a)
}
