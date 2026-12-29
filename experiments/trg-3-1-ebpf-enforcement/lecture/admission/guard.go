// Guard for the dedicated single-assessment experiment. No informer cache.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"io"
	adm "k8s.io/api/admission/v1"
	apps "k8s.io/api/apps/v1"
	v "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const ns = "trg31-protected"
const label = "trg31.io/target"
const gateDir = "/run/trg31-gates"

var digest = regexp.MustCompile("^[a-z0-9._:/-]+@sha256:[a-f0-9]{64}$")
var uid = regexp.MustCompile("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

type guard struct {
	read                          client.Reader
	name, work, image, gate, mode string
	now                           func() time.Time
	allowed, denied, bad          atomic.Uint64
}

func (g *guard) valid() bool {
	return (g.mode == "B" || g.mode == "C" && digest.MatchString(g.gate)) && digest.MatchString(g.image) && g.name != "" && g.work != ""
}
func owned(obj m.Object, kind string) *m.OwnerReference {
	o := m.GetControllerOf(obj)
	if o == nil || o.APIVersion != "apps/v1" || o.Kind != kind || o.UID == "" || o.Name == "" || len(obj.GetOwnerReferences()) != 1 {
		return nil
	}
	return o
}
func safe(c v.Container) bool {
	s := c.SecurityContext
	return s != nil && s.RunAsUser != nil && *s.RunAsUser == 10001 && s.RunAsNonRoot != nil && *s.RunAsNonRoot && (s.Privileged == nil || !*s.Privileged) && s.AllowPrivilegeEscalation != nil && !*s.AllowPrivilegeEscalation && s.ReadOnlyRootFilesystem != nil && *s.ReadOnlyRootFilesystem && s.Capabilities != nil && len(s.Capabilities.Add) == 0 && len(s.Capabilities.Drop) == 1 && s.Capabilities.Drop[0] == "ALL" && (s.SeccompProfile == nil || s.SeccompProfile.Type == v.SeccompProfileTypeRuntimeDefault) && len(c.EnvFrom) == 0 && c.Lifecycle == nil && c.StartupProbe == nil && c.LivenessProbe == nil && c.ReadinessProbe == nil && len(c.VolumeDevices) == 0 && len(c.Ports) == 0 && len(c.Command) == 0 && len(c.Args) == 0 && c.WorkingDir == "" && c.RestartPolicy == nil
}
func mount(c v.Container, name, path string) bool {
	if len(c.VolumeMounts) != 1 {
		return false
	}
	x := c.VolumeMounts[0]
	return x.ReadOnly && x.Name == name && x.MountPath == path && x.SubPath == "" && x.SubPathExpr == "" && x.MountPropagation == nil
}
func (g *guard) checkPod(s v.PodSpec) bool {
	if s.HostNetwork || s.HostPID || s.HostIPC || s.RuntimeClassName != nil || len(s.EphemeralContainers) > 0 || s.ServiceAccountName != "trg31-app" || s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken || len(s.Containers) != 1 || s.SecurityContext == nil || s.SecurityContext.SeccompProfile == nil || s.SecurityContext.SeccompProfile.Type != v.SeccompProfileTypeRuntimeDefault || len(s.SecurityContext.Sysctls) > 0 || s.SecurityContext.FSGroup != nil {
		return false
	}
	app := s.Containers[0]
	if !safe(app) || app.Name != "app" || app.Image != g.image || !mount(app, "plan", "/plan") {
		return false
	}
	for _, e := range app.Env {
		switch e.Name {
		case "TRG31_ROLE":
			if e.Value != "target" || e.ValueFrom != nil {
				return false
			}
		case "TRG31_NAMESPACE":
			if e.Value != ns || e.ValueFrom != nil {
				return false
			}
		case "TRG31_HOLD":
			if e.Value != "1" || e.ValueFrom != nil {
				return false
			}
		case "POD_UID", "POD_IP", "NODE_NAME":
			if e.ValueFrom == nil || e.ValueFrom.FieldRef == nil || e.ValueFrom.FieldRef.FieldPath != map[string]string{"POD_UID": "metadata.uid", "POD_IP": "status.podIP", "NODE_NAME": "spec.nodeName"}[e.Name] {
				return false
			}
		default:
			return false
		}
	}
	if len(app.Env) != 6 {
		return false
	}
	unique := map[string]bool{}
	for _, e := range app.Env {
		if unique[e.Name] {
			return false
		}
		unique[e.Name] = true
	}
	volumes := map[string]v.Volume{}
	for _, x := range s.Volumes {
		volumes[x.Name] = x
	}
	plan := volumes["plan"].ConfigMap
	if plan == nil || plan.Name != "trg31-probes" || len(plan.Items) != 0 {
		return false
	}
	if g.mode == "B" {
		return len(s.InitContainers) == 0 && len(s.Volumes) == 1
	}
	if len(s.InitContainers) != 1 || len(s.Volumes) != 2 {
		return false
	}
	c, h := s.InitContainers[0], volumes["gate"].HostPath
	return s.NodeSelector["trg31.io/eligible"] == "true" && safe(c) && c.Name == "trg31-gate" && c.Image == g.gate && mount(c, "gate", gateDir) && h != nil && h.Path == gateDir && h.Type != nil && *h.Type == v.HostPathDirectory && len(c.Env) == 1 && c.Env[0].Name == "POD_UID" && c.Env[0].ValueFrom != nil && c.Env[0].ValueFrom.FieldRef != nil && c.Env[0].ValueFrom.FieldRef.FieldPath == "metadata.uid"
}
func (g *guard) admit(ctx context.Context, r *adm.AdmissionRequest) string {
	if !g.valid() || r.Namespace != ns || r.Resource.Group != "" || r.Resource.Version != "v1" || r.Resource.Resource != "pods" || r.Kind.Kind != "Pod" || r.SubResource != "" {
		return "scope"
	}
	var p v.Pod
	if json.Unmarshal(r.Object.Raw, &p) != nil || p.Namespace != ns || p.Labels[label] != g.work || !g.checkPod(p.Spec) {
		return "spec"
	}
	ro := owned(&p, "ReplicaSet")
	if ro == nil {
		return "owner"
	}
	if r.Operation == adm.Update {
		var old v.Pod
		if json.Unmarshal(r.OldObject.Raw, &old) != nil || p.UID == "" || old.UID != p.UID || old.Labels[label] != g.work || !reflect.DeepEqual(old.OwnerReferences, p.OwnerReferences) || !g.checkPod(old.Spec) || !reflect.DeepEqual(old.Spec, p.Spec) {
			return "update"
		}
		// Metadata-only updates permit eviction and quarantine while already revoked.
		return ""
	}
	if r.Operation != adm.Create || p.Spec.NodeName != "" || (r.UserInfo.Username != "system:serviceaccount:kube-system:replicaset-controller" && r.UserInfo.Username != "system:kube-controller-manager") {
		return "issuer"
	}
	get := func(k string, o client.Object) bool {
		return g.read.Get(ctx, client.ObjectKey{Namespace: ns, Name: k}, o) == nil && o.GetDeletionTimestamp() == nil && o.GetUID() != "" && o.GetResourceVersion() != ""
	}
	var rs apps.ReplicaSet
	var dep apps.Deployment
	var ata api.ArtifactTrustAssessment
	if !get(ro.Name, &rs) || rs.UID != ro.UID || !get(g.work, &dep) || !get(g.name, &ata) {
		return "missing"
	}
	d := owned(&rs, "Deployment")
	if d == nil || d.UID != dep.UID || d.Name != g.work || rs.Spec.Template.Labels[label] != g.work || dep.Spec.Template.Labels[label] != g.work || dep.Spec.Selector == nil || dep.Spec.Selector.MatchLabels[label] != g.work || !g.checkPod(dep.Spec.Template.Spec) || !g.checkPod(rs.Spec.Template.Spec) {
		return "lineage"
	}
	if ata.Spec.Workload.Kind != "Deployment" || ata.Spec.Workload.Namespace != ns || ata.Spec.Workload.Name != g.work || ata.Spec.ArtifactRef != g.image || ata.Status.ObservedGeneration != ata.Generation || ata.Generation < 1 || ata.Status.TrustState != api.TrustStateTrusted {
		return "assessment"
	}
	var pub, anchor, again v.ConfigMap
	if !get("trg31-decision", &pub) || !get("trg31-anchor", &anchor) {
		return "channel"
	}
	for _, cm := range []*v.ConfigMap{&pub, &anchor} {
		l := cm.Labels
		if l[label] != g.work || l["trg31.io/manager"] != "controller31" || l["trg31.io/assessment"] != string(ata.UID) || l["trg31.io/workload"] != string(dep.UID) {
			return "ownership"
		}
	}
	x := pub.Data
	n, err := strconv.ParseUint(x["generation"], 10, 64)
	var a struct {
		Binding                  struct{ AssessmentUID, WorkloadUID, Backend, Image string }
		Generation               uint64
		State                    string
		Issued, Decided, Expires time.Time
		Version                  int64
	}
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != x["generation"] || len(x) != 9 || json.Unmarshal([]byte(anchor.Data["record"]), &a) != nil || a.Version <= 0 || a.Generation != n || a.State != "TRUSTED" || a.Binding.AssessmentUID != string(ata.UID) || a.Binding.WorkloadUID != string(dep.UID) || a.Binding.Backend != g.mode || a.Binding.Image != g.image {
		return "fence"
	}
	if x["state"] != "TRUSTED" || x["operational"] != "applied" || x["backend"] != g.mode || x["assessmentUID"] != string(ata.UID) || x["workloadUID"] != string(dep.UID) || x["image"] != g.image {
		return "decision"
	}
	cond := meta.FindStatusCondition(ata.Status.Conditions, "TRG31Applied")
	if cond == nil || cond.Status != m.ConditionTrue || cond.ObservedGeneration != ata.Generation || cond.Message != fmt.Sprintf("generation=%d operational=applied", n) {
		return "status"
	}
	if !get("trg31-decision", &again) || again.UID != pub.UID || again.ResourceVersion != pub.ResourceVersion {
		return "race"
	}
	if !get("trg31-anchor", &again) || again.UID != anchor.UID || again.ResourceVersion != anchor.ResourceVersion {
		return "race"
	}
	now := g.now()
	if x["decidedAt"] != a.Decided.UTC().Format(time.RFC3339Nano) || x["expiresAt"] != a.Expires.UTC().Format(time.RFC3339Nano) || a.Decided.After(now) || a.Issued.After(a.Decided) || a.Issued.IsZero() || !a.Expires.After(a.Decided) || a.Expires.Sub(a.Issued) > 12*time.Second || !a.Expires.After(now.Add(5*time.Millisecond)) {
		return "expired"
	}
	return ""
}
func (g *guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/metrics" && r.Method == "GET" {
		fmt.Fprintf(w, "trg31_admissions_total{result=\"allowed\"} %d\ntrg31_admissions_total{result=\"denied\"} %d\ntrg31_admission_malformed_total %d\n", g.allowed.Load(), g.denied.Load(), g.bad.Load())
		return
	}
	var q adm.AdmissionReview
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if r.Method != "POST" || r.URL.Path != "/validate" || e != nil || json.Unmarshal(b, &q) != nil || q.Request == nil || q.Request.UID == "" || q.APIVersion != "admission.k8s.io/v1" || q.Kind != "AdmissionReview" {
		g.bad.Add(1)
		http.Error(w, "invalid review", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2200*time.Millisecond)
	defer cancel()
	start := time.Now()
	cause := g.admit(ctx, q.Request)
	res := adm.AdmissionResponse{UID: q.Request.UID, Allowed: cause == ""}
	if res.Allowed {
		g.allowed.Add(1)
	} else {
		g.denied.Add(1)
		res.Result = &m.Status{Code: 403, Reason: m.StatusReasonForbidden, Message: "TRG31 " + cause}
	}
	log.Printf("admission allowed=%t check=%q elapsed_ns=%d", res.Allowed, cause, time.Since(start).Nanoseconds())
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(adm.AdmissionReview{TypeMeta: q.TypeMeta, Response: &res})
}
func decoderScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	if scheme.AddToScheme(s) != nil || api.AddToScheme(s) != nil {
		panic("scheme")
	}
	return s
}
func serve() {
	cfg, e := rest.InClusterConfig()
	if e != nil {
		log.Fatal("in-cluster config required")
	}
	cfg.Timeout = 2 * time.Second
	cfg.QPS = 40
	cfg.Burst = 60
	rd, e := client.New(cfg, client.Options{Scheme: decoderScheme()})
	if e != nil {
		log.Fatal("client init")
	}
	g := &guard{read: rd, mode: os.Getenv("TRG31_BACKEND"), image: os.Getenv("TRG31_IMAGE"), gate: os.Getenv("TRG31_GATE_IMAGE"), work: os.Getenv("TRG31_WORKLOAD"), name: os.Getenv("TRG31_ASSESSMENT"), now: time.Now}
	if !g.valid() || os.Getenv("TRG31_NAMESPACE") != ns {
		log.Fatal("configuration")
	}
	srv := http.Server{Addr: ":8443", Handler: g, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second}
	log.Fatal(srv.ListenAndServeTLS("/tls/tls.crt", "/tls/tls.key"))
}
func validGate(dir, id string, start time.Time) bool {
	if !uid.MatchString(id) {
		return false
	}
	f := filepath.Join(dir, id)
	st, e := os.Lstat(f)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0444 || !st.ModTime().After(start) || st.Size() != int64(len(id)+1) {
		return false
	}
	b, e := os.ReadFile(f)
	return e == nil && string(b) == id+"\n"
}
func main() {
	if len(os.Args) < 2 {
		log.Fatal("subcommand required")
	}
	switch strings.TrimSpace(os.Args[1]) {
	case "webhook":
		serve()
	case "gate":
		start := time.Now()
		for time.Since(start) < 60*time.Second {
			if validGate(gateDir, os.Getenv("POD_UID"), start) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		log.Fatal("no current attachment receipt")
	case "signer":
		signer()
	case "issue":
		issue()
	default:
		log.Fatal("unknown mode")
	}
}
