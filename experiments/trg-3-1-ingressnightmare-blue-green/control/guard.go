// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	adm "k8s.io/api/admission/v1"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

const gateDir = "/run/trg31-gates"
const certDir = "/usr/local/certificates"

func privileged(x core.Container) bool {
	return x.SecurityContext != nil && x.SecurityContext.Privileged != nil && *x.SecurityContext.Privileged
}
func volumeAt(spec core.PodSpec, x core.Container, path string) (core.Volume, bool) {
	for _, mount := range x.VolumeMounts {
		if mount.MountPath != path {
			continue
		}
		for _, vol := range spec.Volumes {
			if vol.Name == mount.Name && mount.ReadOnly && mount.SubPath == "" && mount.SubPathExpr == "" && mount.MountPropagation == nil {
				return vol, true
			}
		}
	}
	return core.Volume{}, false
}
func validationFlags(x core.Container) bool {
	expected := map[string]string{"--validating-webhook": ":8443", "--validating-webhook-certificate": certDir + "/cert", "--validating-webhook-key": certDir + "/key"}
	for _, arg := range x.Args {
		if arg == "--" {
			return false
		}
		k, value, ok := strings.Cut(arg, "=")
		if !strings.HasPrefix(strings.TrimLeft(k, "-"), "validating-webhook") {
			continue
		}
		want, present := expected[k]
		if !ok || !present || want != value {
			return false
		}
		delete(expected, k)
	}
	return len(expected) == 0
}
func (c *control) checkSpec(side string, s core.PodSpec) bool {
	if s.HostNetwork || s.HostIPC || s.HostPID || len(s.EphemeralContainers) > 0 || s.ServiceAccountName != side || len(s.Containers) != 1 || s.AutomountServiceAccountToken == nil {
		return false
	}
	x := s.Containers[0]
	if privileged(x) || x.Lifecycle != nil {
		return false
	}
	for _, vol := range s.Volumes {
		if vol.HostPath != nil && (side != blue || vol.HostPath.Path != gateDir) {
			return false
		}
	}
	switch side {
	case "proxy", "backend":
		mode := side
		if side == "proxy" {
			mode = "stable"
		}
		cmd := append(slices.Clone(x.Command), x.Args...)
		return x.Name == "app" && x.Image == c.bench && !*s.AutomountServiceAccountToken && len(s.InitContainers) == 0 && slices.Equal(cmd, []string{"/usr/bin/python3", "-I", "-B", "-S", "/opt/bg/traffic/serve.py", "pod", mode})
	case blue, green:
		image := c.a
		if side == green {
			image = c.b
		}
		if x.Name != "controller" || x.Image != image || !*s.AutomountServiceAccountToken || !slices.Equal(x.Command, []string{"/nginx-ingress-controller"}) || !validationFlags(x) {
			return false
		}
		tls, mounted := volumeAt(s, x, certDir)
		if !mounted || tls.Secret == nil || tls.Secret.SecretName == "" {
			return false
		}
		if side == green {
			return len(s.InitContainers) == 0
		}
		if len(s.InitContainers) != 1 {
			return false
		}
		g := s.InitContainers[0]
		gate, ok := volumeAt(s, g, gateDir)
		if !ok || gate.HostPath == nil || gate.HostPath.Path != gateDir || g.Image != c.gate || g.Name != "trg31-gate" || privileged(g) || g.RestartPolicy != nil ||
			len(g.Command) > 0 || len(g.Args) > 0 && !slices.Equal(g.Args, []string{"gate"}) || len(g.Env) != 1 || len(g.EnvFrom) != 0 ||
			g.Env[0].Name != "POD_UID" || g.Env[0].ValueFrom == nil || g.Env[0].ValueFrom.FieldRef == nil || g.Env[0].ValueFrom.FieldRef.FieldPath != "metadata.uid" {
			return false
		}
		for _, mount := range x.VolumeMounts {
			if mount.Name == gate.Name {
				return false
			}
		}
		return true
	}
	return false
}
func matches(obj m.Object, kind string) *m.OwnerReference {
	ref := m.GetControllerOf(obj)
	if ref == nil || ref.APIVersion != "apps/v1" || ref.Kind != kind || ref.Name == "" || ref.UID == "" || len(obj.GetOwnerReferences()) != 1 {
		return nil
	}
	return ref
}
func sameProcess(a, b core.PodSpec) bool {
	if a.ServiceAccountName != b.ServiceAccountName || len(a.Containers) != 1 || len(b.Containers) != 1 {
		return false
	}
	x, y := a.Containers[0], b.Containers[0]
	return x.Name == y.Name && x.Image == y.Image && slices.Equal(x.Command, y.Command) && slices.Equal(x.Args, y.Args)
}
func (c *control) admit(ctx context.Context, r *adm.AdmissionRequest) string {
	if r.Namespace != namespace || r.Resource.Group != "" || r.Resource.Version != "v1" || r.Resource.Resource != "pods" ||
		r.Kind.Kind != "Pod" || r.SubResource != "" || r.UID == "" {
		return "scope"
	}
	var p core.Pod
	if json.Unmarshal(r.Object.Raw, &p) != nil || p.Namespace != namespace {
		return "object"
	}
	side := p.Labels[label]
	if !c.checkSpec(side, p.Spec) {
		return "spec"
	}
	ref := matches(&p, "ReplicaSet")
	if ref == nil {
		return "origin"
	}
	if r.Operation == adm.Update {
		var before core.Pod
		if json.Unmarshal(r.OldObject.Raw, &before) != nil || p.UID == "" || p.UID != before.UID || !reflect.DeepEqual(before.OwnerReferences, p.OwnerReferences) ||
			!reflect.DeepEqual(before.Labels, p.Labels) || !reflect.DeepEqual(before.Spec, p.Spec) {
			return "change"
		}
		return ""
	}
	if r.Operation != adm.Create || p.Spec.NodeName != "" || (r.UserInfo.Username != "system:serviceaccount:kube-system:replicaset-controller" && r.UserInfo.Username != "system:kube-controller-manager") {
		return "issuer"
	}
	var rs apps.ReplicaSet
	var dep apps.Deployment
	if c.Get(ctx, key(ref.Name), &rs) != nil || c.Get(ctx, key(side), &dep) != nil || !live(&rs) || !live(&dep) || rs.UID != ref.UID {
		return "lookup"
	}
	owner := matches(&rs, "Deployment")
	if owner == nil || owner.Name != side || owner.UID != dep.UID {
		return "chain"
	}
	for _, obj := range []struct {
		sel      *m.LabelSelector
		template core.PodTemplateSpec
	}{{dep.Spec.Selector, dep.Spec.Template}, {rs.Spec.Selector, rs.Spec.Template}} {
		sel, e := m.LabelSelectorAsSelector(obj.sel)
		if e != nil || !scoped(obj.sel, side) || !sel.Matches(labels.Set(p.Labels)) ||
			!sel.Matches(labels.Set(obj.template.Labels)) || !c.checkSpec(side, obj.template.Spec) || !sameProcess(p.Spec, obj.template.Spec) {
			return "template"
		}
	}
	if side == "proxy" || side == "backend" {
		return ""
	}
	f, err := c.read(ctx, side)
	if err != nil || f.dep.UID != dep.UID || f.dep.Generation != dep.Generation {
		return "identity"
	}
	if !c.allowed(f, c.clock()) {
		return "authorization"
	}
	// Re-read the CAS fences. Status RV may advance on an unrelated write.
	for _, o := range []*core.ConfigMap{&f.out, &f.journal, &f.src} {
		var cur core.ConfigMap
		if c.Get(ctx, key(o.Name), &cur) != nil || !live(&cur) || cur.UID != o.UID || cur.ResourceVersion != o.ResourceVersion {
			return "race"
		}
	}
	if !c.allowed(f, c.clock()) {
		return "expiry"
	}
	return ""
}
func (c *control) allowed(f *snapshot, now time.Time) bool {
	x := f.old
	if x.State != v.TrustStateTrusted || x.Isolation != "open" || x.Decided.After(now) || !x.Expires.After(now.Add(5*time.Millisecond)) ||
		x.Generation != f.rule.Generation || x.Proof != f.envelope || !confirmed(f, x) || !reflect.DeepEqual(f.out.Data, x.data("applied")) {
		return false
	}
	return f.bind.Side == green || f.rule.Mode == "prepare"
}
func (c *control) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var q adm.AdmissionReview
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if r.Method != "POST" || r.URL.Path != "/validate" || err != nil || json.Unmarshal(raw, &q) != nil || q.Request == nil || q.APIVersion != "admission.k8s.io/v1" || q.Kind != "AdmissionReview" {
		http.Error(w, "invalid review", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2200*time.Millisecond)
	defer cancel()
	before := clock()
	why := c.admit(ctx, q.Request)
	resp := &adm.AdmissionResponse{UID: q.Request.UID, Allowed: why == ""}
	if why != "" {
		resp.Result = &m.Status{Code: 403, Reason: m.StatusReasonForbidden, Message: fmt.Sprintf("TRG BG: %s", why)}
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"event": "admission", "run": c.run, "backend": c.backend, "uid": q.Request.UID, "op": q.Request.Operation, "reason": why, "allowed": resp.Allowed, "before": before, "after": clock()})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(adm.AdmissionReview{TypeMeta: m.TypeMeta{APIVersion: q.APIVersion, Kind: q.Kind}, Response: resp})
}
