// SPDX-License-Identifier: Apache-2.0
// P2C01. This harness drives the original appraisal and status code once per
// command. It never creates an ATA, mutates a workload or asserts enforcement.
package controller

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"sync"
	"time"

	app "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

const (
	nsC    = "trg-q1"
	nameC  = "p2c-target"
	dirC   = "/evidence/p2c01"
	imageC = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
)

var digest = regexp.MustCompile("^.+@sha256:[a-f0-9]{64}$")
var runtimeDigestC = regexp.MustCompile("^((docker-pullable|docker|containerd|cri-o)://)?([^[:space:]@]+@)?(sha256:[0-9a-f]{64})$")

func mustC(err error) {
	if err != nil {
		log.Fatal("p2c01 operation failed")
	}
}

func requireC(ok bool, code string) {
	if !ok {
		log.Fatal(code)
	}
}

func opaqueC(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }

// The typed scheme and namespaced resource mappings are explicit. No cluster
// inventory, discovery, informer, cached data, lists or watches are needed.
func directC() client.Client {
	cfg, err := rest.InClusterConfig()
	mustC(err)
	cfg.Timeout, cfg.QPS, cfg.Burst = 4*time.Second, 40, 60
	scheme := runtime.NewScheme()
	mustC(core.AddToScheme(scheme))
	mustC(app.AddToScheme(scheme))
	mustC(v.AddToScheme(scheme))
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{core.SchemeGroupVersion, app.SchemeGroupVersion, v.GroupVersion})
	mapper.Add(core.SchemeGroupVersion.WithKind("Pod"), meta.RESTScopeNamespace)
	mapper.Add(core.SchemeGroupVersion.WithKind("ConfigMap"), meta.RESTScopeNamespace)
	mapper.Add(app.SchemeGroupVersion.WithKind("StatefulSet"), meta.RESTScopeNamespace)
	mapper.Add(v.GroupVersion.WithKind("ArtifactTrustAssessment"), meta.RESTScopeNamespace)
	cl, err := client.New(cfg, client.Options{Scheme: scheme, Mapper: mapper})
	mustC(err)
	return cl
}

// Validate the very ConfigMap read by appraise, before it can select a URL.
type sourceClientC struct {
	client.Client
	uid, base, key string
}

func (cl *sourceClientC) Get(ctx context.Context, k client.ObjectKey, o client.Object, opts ...client.GetOption) error {
	if err := cl.Client.Get(ctx, k, o, opts...); err != nil {
		return err
	}
	if cm, ok := o.(*core.ConfigMap); ok {
		if k.Name != ControlledEvidenceConfigMap || k.Namespace != nsC || string(cm.UID) != cl.uid ||
			cm.DeletionTimestamp != nil || len(cm.BinaryData) != 0 || len(cm.Data) != 3 ||
			cm.Data["baseURL"] != cl.base || cm.Data["trustedPublicKeyB64"] != cl.key || cm.Data["phase"] != "p2c01" {
			return fmt.Errorf("source binding changed")
		}
	}
	return nil
}

func expectedC() v.ArtifactTrustAssessmentSpec {
	return v.ArtifactTrustAssessmentSpec{
		ArtifactRef: imageC, Workload: v.WorkloadRef{Kind: "StatefulSet", Namespace: nsC, Name: nameC},
		SchedulingStrategy: "PeriodicUniform", Criticality: v.CriticalityMedium,
		StalenessBudget: m.Duration{Duration: 4 * time.Second},
		Sources: []v.SourceSpec{{Type: v.SourceTypeControlledEvidence,
			DegradedCeiling: m.Duration{Duration: 15 * time.Second},
			UntrustedCeiling: m.Duration{Duration: 20 * time.Second}}},
		EnforcementPolicy: v.EnforcementPolicy{
			OnRevoked: v.ActionQuarantine, OnUntrusted: v.ActionQuarantine, OnDegraded: v.ActionQuarantine},
	}
}

type targetC struct {
	ataUID, workloadUID, podUID, containerID, imageID, executedDigest string
	ataGeneration, workloadGeneration int64
}

// A status write is guarded by resourceVersion. Workload reads bracket it but
// do not create an atomic multi-resource Kubernetes transaction.
func observeC(ctx context.Context, c *control31) (v.ArtifactTrustAssessment, targetC) {
	var a v.ArtifactTrustAssessment
	var w app.StatefulSet
	var p core.Pod
	var wg sync.WaitGroup
	wg.Add(3)
	for _, o := range []client.Object{&a, &w, &p} {
		go func(obj client.Object) {
			defer wg.Done()
			name := nameC
			if obj == &p {
				name += "-0"
			}
			mustC(c.Get(ctx, c.key(name), obj))
		}(o)
	}
	wg.Wait()
	for _, o := range []client.Object{&a, &w, &p} {
		requireC(o.GetNamespace() == nsC && o.GetUID() != "" && o.GetResourceVersion() != "" &&
			o.GetDeletionTimestamp() == nil, "target metadata")
	}
	requireC(a.Name == nameC && a.Generation > 0 && len(a.OwnerReferences) == 0 &&
		reflect.DeepEqual(a.Spec, expectedC()), "assessment specification")
	requireC(w.Name == nameC && w.Generation > 0 && w.Spec.Replicas != nil && *w.Spec.Replicas == 1 &&
		w.Spec.Selector != nil && len(w.Spec.Selector.MatchExpressions) == 0 &&
		reflect.DeepEqual(w.Spec.Selector.MatchLabels, map[string]string{"p2c-role":"target"}) &&
		w.Spec.Template.Labels["p2c-role"] == "target", "workload specification")
	requireC(p.Name == nameC+"-0" && p.Labels["p2c-role"] == "target" &&
		len(p.OwnerReferences) == 1 && p.Status.Phase == core.PodRunning && p.Spec.NodeName != "", "target pod")
	owner := m.GetControllerOf(&p)
	requireC(owner != nil && owner.APIVersion == "apps/v1" && owner.Kind == "StatefulSet" &&
		owner.Name == w.Name && owner.UID == w.UID, "target controller")
	for _, spec := range []*core.PodSpec{&w.Spec.Template.Spec, &p.Spec} {
		requireC(!spec.HostNetwork && len(spec.InitContainers) == 0 && len(spec.EphemeralContainers) == 0 &&
			len(spec.Containers) == 1 && spec.Containers[0].Name == "measure" &&
			spec.Containers[0].Image == a.Spec.ArtifactRef, "target image")
	}
	ready := 0
	for _, cond := range p.Status.Conditions {
		if cond.Type == core.PodReady && cond.Status == core.ConditionTrue {
			ready++
		}
	}
	requireC(ready == 1 && len(p.Status.ContainerStatuses) == 1, "pod readiness")
	live := p.Status.ContainerStatuses[0]
	match := runtimeDigestC.FindStringSubmatch(live.ImageID)
	requireC(live.Name == "measure" && live.ContainerID != "" && live.RestartCount == 0 &&
		live.Ready && live.State.Running != nil && len(match) == 5, "container identity")
	return a, targetC{string(a.UID), string(w.UID), string(p.UID), live.ContainerID, live.ImageID,
		match[4], a.Generation, w.Generation}
}

// Use the original /status PUT with the GET resourceVersion. "pending" is
// intentional: this record cannot attest to the subsequent NetworkPolicy PATCH.
func persistC(ctx context.Context, c *control31, f *frame31, pin targetC) map[string]any {
	x := f.desired
	previous := hash31(f.ata.Status)
	for n := 1; n <= 3; n++ {
		if n > 1 {
			time.Sleep(time.Duration(n-1) * 40 * time.Millisecond)
			a, target := observeC(ctx, c)
			// A metadata-only conflict can be retried. Never overwrite another
			// decision, accept a replacement, or appraise the same proof again.
			requireC(target == pin && hash31(a.Status) == previous, "conflict drift")
			f.ata = a
		}
		oldRV := f.ata.ResourceVersion
		requireC(x.State != v.TrustStateTrusted || time.Now().Before(x.Expires), "stale trust")
		before := time.Now().UTC().UnixNano()
		err := c.status(ctx, f, "pending")
		if apierrors.IsConflict(err) {
			continue
		}
		mustC(err)
		requireC(f.ata.ResourceVersion != oldRV && f.ata.ResourceVersion != "" &&
			string(f.ata.UID) == pin.ataUID, "status acknowledgement")
		read, target := observeC(ctx, c)
		after := time.Now().UTC().UnixNano()
		requireC(target == pin && after >= before && read.ResourceVersion == f.ata.ResourceVersion &&
			hash31(read.Status) == hash31(f.ata.Status) && read.Status.TrustState == x.State &&
			read.Status.CurrentEnforcementAction == x.Action && read.Status.ObservedGeneration == read.Generation,
			"status readback")
		cond := meta.FindStatusCondition(read.Status.Conditions, "TRG31Applied")
		requireC(cond != nil && cond.Status == m.ConditionFalse && cond.ObservedGeneration == read.Generation &&
			cond.Message == fmt.Sprintf("generation=%d operational=pending", x.Generation), "decision generation")
		requireC(x.State != v.TrustStateTrusted || time.Now().Before(x.Expires), "expired trust")
		f.ata = read
		return map[string]any{
			"uid_sha256": opaqueC(pin.ataUID), "rv_sha256": opaqueC(read.ResourceVersion),
			"state": read.Status.TrustState, "action": read.Status.CurrentEnforcementAction,
			"generation": x.Generation, "observed_generation": read.Status.ObservedGeneration,
			"before_utc_ns": before, "after_utc_ns": after, "attempts": n,
			"workload_uid_sha256": opaqueC(pin.workloadUID), "pod_uid_sha256": opaqueC(pin.podUID),
			"spec_sha256": hash31(read.Spec), "executed_digest": pin.executedDigest,
			"image_id_sha256": opaqueC(pin.imageID),
		}
	}
	log.Fatal("status conflict limit")
	return nil
}

func RunQ1() {
	cl := directC()
	ctx, cancel := context.WithTimeout(context.Background(), 220*time.Second)
	defer cancel()
	c := control31{ns: nsC, name: nameC, work: nameC, Client: cl, clock: time.Now, image: imageC,
		http: &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}}
	initial, pin := observeC(ctx, &c)
	requireC(hash31(initial.Status) == hash31(v.ArtifactTrustAssessmentStatus{}), "unexpected initial status")
	f := frame31{ata: initial}
	// The native status serializer reads only this generation field. Its
	// value is taken from the live StatefulSet. No Deployment is addressed.
	f.dep.Generation = pin.workloadGeneration
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	mustC(err)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	mustC(err)
	defer listener.Close()
	path := dirC + "/latest.json"
	srv := &http.Server{ReadHeaderTimeout: time.Second,
		Handler: sourceHandler(imageC, func() ([]byte, error) { return os.ReadFile(path) })}
	go srv.Serve(listener)
	var src core.ConfigMap
	mustC(cl.Get(ctx, c.key(ControlledEvidenceConfigMap), &src))
	requireC(ControlledEvidenceConfigMap == "p2c-controlled-evidence" && src.UID != "" &&
		src.ResourceVersion != "" && src.DeletionTimestamp == nil && src.Data["phase"] == "p2c01" &&
		len(src.Data) == 1 && len(src.BinaryData) == 0, "source initialization")
	key := base64.StdEncoding.EncodeToString(pub)
	base := "http://" + listener.Addr().String()
	uid := string(src.UID)
	src.Data["baseURL"], src.Data["trustedPublicKeyB64"] = base, key
	mustC(cl.Update(ctx, &src))
	requireC(string(src.UID) == uid, "source update")
	c.Client = &sourceClientC{Client: cl, uid: uid, base: base, key: key}
	r := bufio.NewScanner(os.Stdin)
	stage := "start"
	for r.Scan() {
		cmd := r.Text()
		requireC((cmd == "trusted" && (stage == "start" || stage == "trusted" || stage == "revoked")) ||
			(cmd == "revoked" && stage == "trusted"), "command order")
		// The initial observation already precedes the first command.
		if stage != "start" {
			a, target := observeC(ctx, &c)
			requireC(target == pin && hash31(a.Status) == hash31(f.ata.Status), "assessment drift")
			f.ata = a
		}
		if stage == "trusted" {
			requireC(time.Now().Before(f.before.Expires), "previous lease")
		}
		value, err := sign(priv.Seed(), imageC, cmd, time.Now(), f.before.Version)
		mustC(err)
		raw, err := json.Marshal(value)
		mustC(err)
		tmp, err := os.CreateTemp(dirC, "issue-")
		mustC(err)
		_, err = tmp.Write(raw)
		mustC(err)
		mustC(tmp.Sync())
		mustC(tmp.Close())
		mustC(os.Rename(tmp.Name(), path))
		dir, err := os.Open(dirC)
		mustC(err)
		mustC(dir.Sync())
		mustC(dir.Close())
		published := time.Now().UTC()
		decision, err := c.appraise(ctx, &f)
		mustC(err)
		requireC(decision.Version == value.Statement.Version && decision.Digest == value.Hash &&
			decision.KeyPin == hash31(key) && decision.Generation == f.before.Generation+1, "evidence mismatch")
		requireC(cmd == "revoked" && decision.State == v.TrustStateRevoked && decision.Action == v.ActionQuarantine ||
			cmd == "trusted" && decision.State == v.TrustStateTrusted && decision.Action == "", "decision mismatch")
		f.desired = decision
		persisted := persistC(ctx, &c, &f, pin)
		mustC(json.NewEncoder(os.Stdout).Encode(map[string]any{
			"statement": value, "published": published, "decision": decision, "persisted": persisted}))
		f.before = decision
		if stage == "revoked" {
			return
		}
		stage = cmd
	}
	mustC(r.Err())
}
