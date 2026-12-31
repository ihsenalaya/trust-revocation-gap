package controller

// One short integration trial. The native controller step, collector, trust
// policy, status, journal and network policy are unchanged. Only the stimulus
// and invocation times are controlled. Source and controller are co-located.
import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	netv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	core "k8s.io/api/core/v1"
	m "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/fence32"
)

func check33(e error) {
	if e != nil {
		panic(e)
	}
}
func require33(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func env33(k string) string { v := os.Getenv(k); require33(v != "", k); return v }
func mono33() int64 {
	var t unix.Timespec
	check33(unix.ClockGettime(unix.CLOCK_MONOTONIC, &t))
	return t.Nano()
}
func event33(k string, m map[string]any) {
	m["k"] = k
	m["ns"] = mono33()
	check33(json.NewEncoder(os.Stdout).Encode(m))
}
func json33(v any) string { b, e := json.Marshal(v); check33(e); return string(b) }

type observe33 struct {
	client.Client
	journal   client.ObjectKey
	pre, post int64
	policy    policy38
}

func (o *observe33) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if _, ok := obj.(*core.ConfigMap); !ok || client.ObjectKeyFromObject(obj) != o.journal {
		return o.Client.Update(ctx, obj, opts...)
	}
	o.pre = mono33()
	e := o.Client.Update(ctx, obj, opts...)
	o.post = mono33()
	return e
}

// The native c.policy path owns all network operations. This recorder
// constrains the one disposable policy further and clocks actual API calls.
// It never equates NotFound alone with a successful release.
type policy38 struct {
	run, assessment, workload string
	uid, rv                   string
	deleted, absent           bool
}

func (p *policy38) match(np *netv1.NetworkPolicy) bool {
	ref := m.GetControllerOf(np)
	spec := netv1.NetworkPolicySpec{PodSelector: m.LabelSelector{MatchLabels: map[string]string{target31: p.run}}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress, netv1.PolicyTypeEgress}}
	return np.Namespace == "trg31-controls" && np.Name == "trustgap-quarantine-"+p.run &&
		len(np.OwnerReferences) == 1 && ref != nil && ref.Name == p.run && ref.Kind == "ArtifactTrustAssessment" &&
		ref.APIVersion == "trust.trustgap.io/v1alpha1" && string(ref.UID) == p.assessment &&
		np.Labels[target31] == p.run && np.Labels["trg31.io/assessment"] == p.assessment &&
		np.Labels["trg31.io/workload"] == p.workload && np.Labels["trg31.io/manager"] == "controller31" &&
		np.DeletionTimestamp == nil && reflect.DeepEqual(np.Spec, spec)
}

func (p *policy38) bound(np *netv1.NetworkPolicy, opts []client.DeleteOption) bool {
	pre := (&client.DeleteOptions{}).ApplyOptions(opts).Preconditions
	return !p.deleted && !p.absent && p.uid != "" && p.rv != "" && p.match(np) &&
		string(np.UID) == p.uid && np.ResourceVersion == p.rv &&
		pre != nil && pre.UID != nil && pre.ResourceVersion != nil &&
		*pre.UID == np.UID && *pre.ResourceVersion == np.ResourceVersion
}

func (p *policy38) event(name string, before, after int64) {
	event33(name, map[string]any{"run": p.run, "uid": p.uid, "rv": p.rv, "pre_ns": before, "post_ns": after,
		"assessment_uid": p.assessment, "workload_uid": p.workload})
}

func (o *observe33) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	np, ok := obj.(*netv1.NetworkPolicy)
	if !ok {
		return o.Client.Create(ctx, obj, opts...)
	}
	p := &o.policy
	if p.uid != "" || !p.match(np) {
		return fmt.Errorf("unbound policy create")
	}
	start := mono33()
	err := o.Client.Create(ctx, obj, opts...)
	end := mono33()
	if err != nil {
		return err
	}
	if !p.match(np) || np.UID == "" || np.ResourceVersion == "" {
		return fmt.Errorf("unverified policy create")
	}
	p.uid, p.rv = string(np.UID), np.ResourceVersion
	p.event("policy_created", start, end)
	return nil
}

func (o *observe33) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	np, ok := obj.(*netv1.NetworkPolicy)
	p := &o.policy
	if !ok || !p.bound(np, opts) {
		return fmt.Errorf("unbound policy delete")
	}
	start := mono33()
	err := o.Client.Delete(ctx, obj, opts...)
	end := mono33()
	if err != nil {
		return fmt.Errorf("unconfirmed policy delete: %v", err)
	}
	p.deleted = true
	p.event("policy_delete", start, end)
	return nil
}

func (o *observe33) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*netv1.NetworkPolicy); !ok {
		return o.Client.Get(ctx, key, obj, opts...)
	}
	p := &o.policy
	if key.Name != "trustgap-quarantine-"+p.run || key.Namespace != "trg31-controls" {
		return fmt.Errorf("unbound policy read")
	}
	start := mono33()
	err := o.Client.Get(ctx, key, obj, opts...)
	end := mono33()
	if p.deleted && !p.absent && apierrors.IsNotFound(err) {
		p.absent = true
		p.event("policy_absent", start, end)
	}
	return err
}

func await33(l *net.TCPListener, plan string) net.Conn {
	check33(l.SetDeadline(time.Now().Add(110 * time.Second)))
	for {
		c, e := l.Accept()
		check33(e)
		check33(c.SetReadDeadline(time.Now().Add(2 * time.Second)))
		line, err := bufio.NewReaderSize(c, 128).ReadSlice('\n')
		if err == nil && len(line) == 65 {
			data := string(line[:64])
			raw, e := hex.DecodeString(data)
			if e == nil && len(raw) == 32 && hex.EncodeToString(raw) == data && subtle.ConstantTimeCompare([]byte(fence32.SHA(data)), []byte(plan)) == 1 {
				return c
			}
		}
		c.Close()
	}
}

func RunRegrant38() {
	run := env33("RUN")
	require33(len(validation.IsDNS1123Label(run)) == 0 && strings.HasPrefix(run, "trg32-") && len(run) <= 42 && idleSuffix32 == "-"+run, "disposable trial scope")
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	check33(e)
	require33(strings.TrimSpace(string(boot)) == env33("BOOT"), "boot mismatch")
	require33(len(validation.IsDNS1123Subdomain(env33("NODE"))) == 0, "node")
	plan := env33("PLAN_SHA")
	require33(len(plan) == 64, "plan")
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	check33(e)
	defer clear(key)
	src, sign, e := ed25519.GenerateKey(rand.Reader)
	check33(e)
	defer clear(sign)
	enc := base64.StdEncoding.EncodeToString
	cfg := fence32.Config{ClusterUID: env33("CLUSTER_UID"), NamespaceUID: env33("NS_UID"), Namespace: "trg31-controls",
		Workload: run, Image: env33("IMAGE"), Backend: "C", JournalNamespace: "trg31-system", JournalName: run, JournalUID: env33("JOURNAL_UID"), PublicKeyB64: enc(pub), SourceKeyB64: enc(src)}
	rc, e := rest.InClusterConfig()
	check33(e)
	rc.QPS = 40
	rc.Burst = 60
	rc.Timeout = 3 * time.Second
	sch := runtime.NewScheme()
	check33(scheme.AddToScheme(sch))
	check33(v.AddToScheme(sch))
	cl, e := client.New(rc, client.Options{Scheme: sch})
	check33(e)
	watch := &observe33{Client: cl, journal: client.ObjectKey{Namespace: cfg.JournalNamespace, Name: run}}
	clock := map[int64][2]int64{}
	c := &control31{Client: watch, backend: "C", ns: cfg.Namespace, name: run, work: run, image: cfg.Image,
		store: state32{config: cfg, private: key}, clock: func() time.Time {
			lo := mono33()
			t := time.Now()
			hi := mono33()
			clock[t.UnixNano()] = [2]int64{lo, hi}
			return t
		},
		http: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	ctx, cancel := context.WithTimeout(context.Background(), 135*time.Second)
	defer cancel()
	var f frame31
	check33(c.load(ctx, &f))
	require33(f.before.Generation == 0 && f.ata.Spec.EnforcementPolicy.OnRevoked == v.ActionQuarantine && f.ata.Spec.Sources[0].DegradedCeiling.Duration >= lease31, "invalid bootstrap or policy")
	j, e := c.snapshot32(ctx)
	check33(e)
	require33(len(j.Data) == 1 && j.Data["bootstrap"] == "trg32/v1" && j.Labels["trg32.io/revoke"] == run, "journal scope")
	bind := f.before.Binding
	watch.policy = policy38{run: run, assessment: bind.AssessmentUID, workload: bind.WorkloadUID}
	_, e = cfg.Reason(bind.AssessmentUID, bind.WorkloadUID, "grant")
	check33(e)
	var body atomic.Value
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	check33(e)
	server := http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		val, _ := body.Load().(string)
		if r.Method != "GET" || r.URL.EscapedPath() != "/evidence/"+url.PathEscape(cfg.Image) || val == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, val)
	})}
	go server.Serve(listener)
	defer server.Close()
	cm := core.ConfigMap{ObjectMeta: m.ObjectMeta{Name: ControlledEvidenceConfigMap, Namespace: c.ns, Labels: map[string]string{"trg32.io/revoke": run}},
		Data: map[string]string{"baseURL": "http://" + listener.Addr().String(), "trustedPublicKeyB64": cfg.SourceKeyB64}}
	check33(c.Create(ctx, &cm))
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{Port: 18183})
	check33(e)
	defer l.Close()
	event33("keys", map[string]any{"public": cfg.PublicKeyB64, "source": cfg.SourceKeyB64})
	var g int64
	publish := func(intent string) {
		g++
		reason, e := cfg.Reason(bind.AssessmentUID, bind.WorkloadUID, intent)
		check33(e)
		state := "trusted"
		if intent == "revoke" {
			state = "revoked"
		}
		s := map[string]any{"subject": cfg.Image, "status": state, "version": g, "issued_at": time.Now().UTC().Format(time.RFC3339Nano), "reason": reason}
		raw := json33(s)
		sig := enc(ed25519.Sign(sign, []byte(raw)))
		msg := json33(map[string]any{"statement": s, "payload_b64": enc([]byte(raw)), "signature_b64": sig, "signing_key_b64": cfg.SourceKeyB64, "payload_sha256": fence32.SHA(raw)})
		signal := mono33()
		body.Store(msg)
		watch.pre = 0
		watch.post = 0
		sub, done := context.WithTimeout(ctx, 10*time.Second)
		defer done()
		err := c.step(sub)
		if err != nil {
			event33("step_error", map[string]any{"g": g, "error": err.Error()})
			panic("controller failed")
		}
		after, e := c.snapshot32(sub)
		check33(e)
		rec, e := cfg.Open(cfg.JournalUID, after.Data, time.Now())
		check33(e)
		require33(int64(rec.Generation) == g && rec.Version == g && rec.Digest == fence32.SHA(raw) && rec.State == strings.ToUpper(state) && rec.Binding == fence32.Binding(bind), "decision divergence")
		pair, ok := clock[rec.Decided.UnixNano()]
		require33(ok && pair[0] >= signal && pair[1] <= watch.pre && watch.pre <= watch.post, "decision time")
		event33("decision", map[string]any{"g": g, "signal_ns": signal, "t0_ns": pair[0], "t0_hi_ns": pair[1], "put_begin_ns": watch.pre, "put_ack_ns": watch.post,
			"record": after.Data["record"], "signature": after.Data["signature"], "scope_sha256": cfg.ScopeHash(), "rv": after.ResourceVersion, "stimulus": raw, "source_signature": sig})
	}
	publish("grant")
	event33("ready", map[string]any{"assess_uid": bind.AssessmentUID, "work_uid": bind.WorkloadUID, "spec_hash": bind.SpecHash})
	wait := make(chan net.Conn, 1)
	go func() { wait <- await33(l, plan) }()
	var conn net.Conn
	for conn == nil {
		select {
		case conn = <-wait:
		case <-time.After(4 * time.Second):
			publish("renew")
		}
	}
	defer conn.Close()
	l.Close()
	publish("renew")
	target := time.Now().Truncate(time.Second).Add(6 * time.Second)
	scheduled := mono33() + time.Until(target).Nanoseconds()
	at := scheduled - 3125000000
	regrant := scheduled + int64(2100*time.Millisecond)
	event33("plan", map[string]any{"at": at, "scheduled_ns": scheduled, "grant_g": g, "revoke_g": g + 1, "regrant_ns": regrant, "regrant_g": g + 2})
	check33(conn.SetWriteDeadline(time.Now().Add(time.Second)))
	_, e = fmt.Fprintf(conn, "%d\n", at)
	check33(e)
	time.Sleep(time.Duration(scheduled - mono33()))
	publish("revoke")
	require33(watch.policy.uid != "" && !watch.policy.deleted && mono33() < regrant, "withdrawal not confirmed in allotted window")
	time.Sleep(time.Duration(regrant - mono33()))
	publish("grant")
	require33(watch.policy.deleted && watch.policy.absent, "missing deletion or readback")
}
