//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const sa = "/var/run/secrets/kubernetes.io/serviceaccount/"
const limit = 4 << 20

type api struct {
	cfg    config
	client *http.Client
}

func newAPI(c config) (*api, error) {
	data, e := os.ReadFile(sa + "ca.crt")
	pool := x509.NewCertPool()
	if e != nil || !pool.AppendCertsFromPEM(data) {
		return nil, reject
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, MaxIdleConnsPerHost: 2}
	return &api{c, &http.Client{Transport: transport, Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return reject }}}, nil
}

// No proxies, bearer forwarding, writes or list operations outside this namespace.
func (a *api) get(ctx context.Context, route string, out any) (uint64, uint64, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", "https://kubernetes.default.svc"+route, nil)
	if e != nil {
		return 0, 0, reject
	}
	token, e := os.ReadFile(sa + "token")
	if e != nil || len(token) == 0 {
		return 0, 0, reject
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	start := mono()
	res, e := a.client.Do(req)
	if e != nil {
		return 0, 0, reject
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return 0, 0, reject
	}
	body, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	received := mono()
	if e != nil || len(body) > limit || json.Unmarshal(body, out) != nil {
		return 0, 0, reject
	}
	return start, received, nil
}

type owner struct {
	APIVersion, Kind, Name, UID string
	Controller                  bool
}
type metadata struct {
	Name, Namespace, UID, ResourceVersion string
	Generation                            int64
	DeletionTimestamp                     *string
	Labels                                map[string]string
	OwnerReferences                       []owner
}

func valid(m metadata, ns, name string) bool {
	return nameOK(name) && m.Name == name && m.Namespace == ns && uid.MatchString(m.UID) && m.ResourceVersion != "" && m.DeletionTimestamp == nil
}
func owned(m metadata, kind string) (owner, error) {
	if len(m.OwnerReferences) != 1 {
		return owner{}, reject
	}
	o := m.OwnerReferences[0]
	if !o.Controller || o.APIVersion != "apps/v1" || o.Kind != kind || !uid.MatchString(o.UID) || !nameOK(o.Name) {
		return owner{}, reject
	}
	return o, nil
}

type containerSpec struct {
	Name, Image     string
	SecurityContext struct{ Privileged *bool }
}
type phase struct {
	Name, ContainerID, ImageID string
	RestartCount               int
	State                      struct {
		Running    *struct{ StartedAt string }
		Terminated *struct{ ExitCode *int }
	}
}
type pod struct {
	Metadata metadata
	Spec     struct {
		NodeName, ServiceAccountName                    string
		HostNetwork, HostPID, HostIPC                   bool
		Containers, InitContainers, EphemeralContainers []containerSpec
	}
	Status struct {
		ContainerStatuses, InitContainerStatuses []phase
		PodIP, Phase                             string
		PodIPs                                   []struct{ IP string }
		Conditions                               []struct{ Type, Status string }
	}
}

func validSpec(p pod, c config) bool {
	s := p.Spec
	if !c.valid() || s.ServiceAccountName != c.Workload {
		return false
	}
	if !valid(p.Metadata, c.Namespace, p.Metadata.Name) || p.Metadata.Labels[selector] != c.Workload || s.NodeName != c.Node ||
		s.HostNetwork || s.HostPID || s.HostIPC || len(s.Containers) != 1 || len(s.InitContainers) != 1 || len(s.EphemeralContainers) != 0 {
		return false
	}
	app, g := s.Containers[0], s.InitContainers[0]
	return app.Name == "controller" && app.Image == c.Image && g.Name == gateName && g.Image == c.Gate &&
		(app.SecurityContext.Privileged == nil || !*app.SecurityContext.Privileged) &&
		(g.SecurityContext.Privileged == nil || !*g.SecurityContext.Privileged)
}

type workload struct {
	Metadata metadata
	Spec     struct {
		Selector struct{ MatchLabels map[string]string }
		Template struct{ Metadata metadata }
	}
}
type condition struct {
	Type, Status, Message string
	ObservedGeneration    int64
}
type assessment struct {
	Metadata metadata
	Spec     struct {
		ArtifactRef string
		Workload    struct{ Kind, Name, Namespace string }
	}
	Status struct {
		TrustState         string
		Conditions         []condition
		ObservedGeneration int64
	}
}
type cm struct {
	Metadata metadata
	Data     map[string]string
}

func (a *api) base() string { return "/api/v1/namespaces/" + a.cfg.Namespace + "/" }
func (a *api) list(ctx context.Context) ([]pod, error) {
	var result struct {
		Metadata struct{ Continue, ResourceVersion string }
		Items    []pod
	}
	q := url.Values{"fieldSelector": {"spec.nodeName=" + a.cfg.Node}, "labelSelector": {selector + "=" + a.cfg.Workload}}
	_, _, e := a.get(ctx, a.base()+"pods?"+q.Encode(), &result)
	if e != nil || result.Metadata.Continue != "" || result.Metadata.ResourceVersion == "" || len(result.Items) > 32 {
		return nil, reject
	}
	return result.Items, nil
}
func (a *api) reread(ctx context.Context, p pod) (pod, error) {
	var current pod
	if !nameOK(p.Metadata.Name) {
		return current, reject
	}
	_, _, e := a.get(ctx, a.base()+"pods/"+p.Metadata.Name, &current)
	if e != nil || current.Metadata.UID != p.Metadata.UID || !validSpec(current, a.cfg) {
		return pod{}, reject
	}
	return current, nil
}
func validateOwners(p pod, rs, dep workload, c config) bool {
	o, e := owned(p.Metadata, "ReplicaSet")
	if e != nil || !valid(rs.Metadata, c.Namespace, o.Name) || rs.Metadata.UID != o.UID {
		return false
	}
	w, e := owned(rs.Metadata, "Deployment")
	return e == nil && w.Name == c.Workload && valid(dep.Metadata, c.Namespace, w.Name) && dep.Metadata.UID == w.UID &&
		dep.Spec.Selector.MatchLabels[selector] == c.Workload && dep.Spec.Template.Metadata.Labels[selector] == c.Workload &&
		rs.Spec.Template.Metadata.Labels[selector] == c.Workload
}
func (a *api) owner(ctx context.Context, p pod) (string, error) {
	var rs, dep workload
	ref, e := owned(p.Metadata, "ReplicaSet")
	if e != nil || !validSpec(p, a.cfg) {
		return "", reject
	}
	route := "/apis/apps/v1/namespaces/" + a.cfg.Namespace + "/"
	if _, _, e = a.get(ctx, route+"replicasets/"+ref.Name, &rs); e != nil {
		return "", e
	}
	if _, _, e = a.get(ctx, route+"deployments/"+a.cfg.Workload, &dep); e != nil {
		return "", e
	}
	if !validateOwners(p, rs, dep, a.cfg) {
		return "", reject
	}
	return dep.Metadata.UID, nil
}
func running(p pod, c config) (bool, string, error) {
	if !validSpec(p, c) || len(p.Status.InitContainerStatuses) != 1 {
		return false, "", reject
	}
	g := p.Status.InitContainerStatuses[0]
	if g.Name != gateName || !sameImage(g.ImageID, c.Gate) || !runtimeRE.MatchString(g.ContainerID) {
		return false, "", reject
	}
	if g.State.Running != nil && g.State.Terminated == nil {
		for _, s := range p.Status.ContainerStatuses {
			if s.State.Running != nil {
				return false, "", reject
			}
		}
		return true, g.ContainerID, nil
	}
	t := g.State.Terminated
	if t == nil || t.ExitCode == nil || *t.ExitCode != 0 || len(p.Status.ContainerStatuses) != 1 {
		return false, "", reject
	}
	s := p.Status.ContainerStatuses[0]
	if s.Name != "controller" || s.State.Running == nil || s.State.Terminated != nil || !sameImage(s.ImageID, c.Image) ||
		!runtimeRE.MatchString(s.ContainerID) || s.ContainerID == g.ContainerID {
		return false, "", reject
	}
	return false, s.ContainerID, nil
}
func (a *api) decision(ctx context.Context, notify func(update) error) (assessment, response, error) {
	c := a.cfg
	var ata assessment
	var m, anchor cm
	base := "/apis/trust.trustgap.io/v1alpha1/namespaces/" + c.Namespace + "/artifacttrustassessments/"
	if _, _, e := a.get(ctx, base+c.Assessment, &ata); e != nil {
		return ata, response{}, e
	}
	w := ata.Spec.Workload
	if !valid(ata.Metadata, c.Namespace, c.Assessment) || ata.Spec.ArtifactRef != c.Image ||
		w.Kind != "Deployment" || w.Name != c.Workload || w.Namespace != c.Namespace || ata.Metadata.Generation <= 0 ||
		ata.Status.ObservedGeneration != ata.Metadata.Generation {
		return ata, response{}, reject
	}
	begin, end, e := a.get(ctx, a.base()+"configmaps/trg31-decision-blue", &m)
	if e != nil || !valid(m.Metadata, c.Namespace, "trg31-decision-blue") {
		return ata, response{}, reject
	}
	read := func(name string, into *cm) error {
		lo, hi, e := a.get(ctx, a.base()+"configmaps/"+name, into)
		if e != nil {
			return e
		}
		if name == "trg31-anchor-blue" {
			u, e := parseUpdate(c, *into, lo, hi)
			if e != nil {
				return e
			}
			if u.Record.State == "REVOKED" {
				return notify(u)
			}
		}
		return nil
	}
	if read("trg31-anchor-blue", &anchor) != nil || !fenced(c, ata, m, anchor) {
		return ata, response{}, reject
	}
	// Race check exactly the two published objects. A later update still has to
	// propagate and is bounded by the local expiry, not a distributed transaction.
	for _, obj := range []cm{m, anchor} {
		var fresh cm
		if read(obj.Metadata.Name, &fresh) != nil || !unchanged(c, obj, fresh) {
			return ata, response{}, reject
		}
	}
	return ata, response{m.Metadata.UID, m.Data, begin, end, anchor.Metadata.UID, anchor.Data["record"]}, nil
}

func unchanged(c config, before, now cm) bool {
	return valid(now.Metadata, c.Namespace, before.Metadata.Name) && now.Metadata.UID == before.Metadata.UID && now.Metadata.ResourceVersion == before.Metadata.ResourceVersion && hash(before.Data) == hash(now.Data)
}
func fenced(c config, ata assessment, m, anchor cm) bool {
	d := m.Data
	if !valid(anchor.Metadata, c.Namespace, "trg31-anchor-blue") || !valid(m.Metadata, c.Namespace, "trg31-decision-blue") || m.Metadata.UID == anchor.Metadata.UID ||
		len(anchor.Data) != 1 || len(d) != 12 || (d["operational"] != "pending" && d["operational"] != "applied" && d["operational"] != "failed") {
		return false
	}
	for _, cm := range []cm{m, anchor} {
		l := cm.Metadata.Labels
		if len(cm.Metadata.OwnerReferences) != 0 || len(l) != 4 || l[selector] != c.Workload || l["trg31.io/assessment"] != ata.Metadata.UID ||
			l["trg31.io/workload"] != d["workloadUID"] || l["trg31.io/manager"] != "controller31" {
			return false
		}
	}
	var r struct {
		Withdrawn, DrainUntil, Isolation string
		Binding                          struct{ Backend, AssessmentUID, WorkloadUID, Image string }
		Generation                       uint64
		State                            string
		Version                          int64
		Issued, Decided, Expires         time.Time
	}
	if json.Unmarshal([]byte(anchor.Data["record"]), &r) != nil ||
		r.Generation == 0 || strconv.FormatUint(r.Generation, 10) != d["generation"] ||
		r.Binding.Backend != c.Mode || r.Withdrawn != d["withdrawnAt"] || r.DrainUntil != d["drainUntil"] || r.Isolation != d["isolation"] || r.Binding.Image != c.Image || r.Binding.AssessmentUID != ata.Metadata.UID || r.Binding.WorkloadUID != d["workloadUID"] ||
		r.State != d["state"] || r.Decided.UTC().Format(time.RFC3339Nano) != d["decidedAt"] || r.Expires.UTC().Format(time.RFC3339Nano) != d["expiresAt"] {
		return false
	}
	// Expired or missing upstream evidence may justify denial, never a grant.
	return r.State != "TRUSTED" || (r.Version > 0 && !r.Issued.IsZero() && !r.Issued.After(r.Decided) && r.Expires.Sub(r.Issued) <= maxTTL)
}
func applied(ata assessment, generation string) bool {
	if ata.Status.TrustState != "TRUSTED" || ata.Metadata.Generation <= 0 || ata.Status.ObservedGeneration != ata.Metadata.Generation {
		return false
	}
	count := 0
	for _, c := range ata.Status.Conditions {
		if c.Type == "TRG31Applied" {
			if c.Status != "True" || c.ObservedGeneration != ata.Metadata.Generation || c.Message != "generation="+generation+" operational=applied" {
				return false
			}
			count++
		}
	}
	return count == 1
}
