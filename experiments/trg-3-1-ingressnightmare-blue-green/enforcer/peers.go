//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"net/url"
	"time"
)

// A remote IPv4 address is never the authority. Require a live, unique
// Kubernetes lineage for each address before using a short-lived snapshot.
const peerTTL = 2 * time.Second

type peer struct {
	Pod, Runtime, Role, Deployment, ReplicaSet string
	IP                                         uint64
}
type snapshot struct {
	Proxy, Backend peer
	Until          uint64
}

func address(p pod) uint64 {
	ip, e := netip.ParseAddr(p.Status.PodIP)
	if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || len(p.Status.PodIPs) != 1 || p.Status.PodIPs[0].IP != ip.String() {
		return 0
	}
	x := ip.As4()
	return uint64(binary.BigEndian.Uint32(x[:]))
}

func identify(c config, p pod, rs, dep workload) (peer, error) {
	role := p.Metadata.Labels[selector]
	c.Workload = role
	if (role != "proxy" && role != "backend") || !valid(p.Metadata, c.Namespace, p.Metadata.Name) ||
		!validateOwners(p, rs, dep, c) || p.Spec.ServiceAccountName != role || !nameOK(p.Spec.NodeName) ||
		p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC || len(p.Spec.Containers) != 1 || len(p.Status.ContainerStatuses) != 1 ||
		len(p.Spec.InitContainers) != 0 || len(p.Spec.EphemeralContainers) != 0 || p.Status.Phase != "Running" || address(p) == 0 {
		return peer{}, reject
	}
	app, s := p.Spec.Containers[0], p.Status.ContainerStatuses[0]
	if app.Name != "app" || app.Image != c.Bench || s.Name != "app" || !sameImage(s.ImageID, c.Bench) || !runtimeRE.MatchString(s.ContainerID) ||
		s.State.Running == nil || s.State.Terminated != nil || (app.SecurityContext.Privileged != nil && *app.SecurityContext.Privileged) {
		return peer{}, reject
	}
	ready := 0
	for _, cond := range p.Status.Conditions {
		if cond.Type == "Ready" {
			if cond.Status != "True" {
				return peer{}, reject
			}
			ready++
		}
	}
	if ready != 1 {
		return peer{}, reject
	}
	return peer{p.Metadata.UID, s.ContainerID, role, dep.Metadata.UID, rs.Metadata.UID, address(p)}, nil
}
func (a *api) peers(ctx context.Context) (snapshot, error) {
	var s snapshot
	var answer struct {
		Metadata struct{ Continue, ResourceVersion string }
		Items    []pod
	}
	q := url.Values{"labelSelector": {selector + " in (proxy,backend)"}}
	// Charge all GETs and LIST latency to the lifetime, not just time after response.
	s.Until = bootTime() + uint64(peerTTL)
	_, _, e := a.get(ctx, a.base()+"pods?"+q.Encode(), &answer)
	if e != nil || answer.Metadata.Continue != "" || answer.Metadata.ResourceVersion == "" || len(answer.Items) != 2 {
		return s, reject
	}
	route := "/apis/apps/v1/namespaces/" + a.cfg.Namespace + "/"
	for _, p := range answer.Items {
		role := p.Metadata.Labels[selector]
		ref, e := owned(p.Metadata, "ReplicaSet")
		if e != nil || (role != "proxy" && role != "backend") {
			return s, reject
		}
		var rs, dep workload
		if _, _, e = a.get(ctx, route+"replicasets/"+ref.Name, &rs); e != nil {
			return s, reject
		}
		if _, _, e = a.get(ctx, route+"deployments/"+role, &dep); e != nil {
			return s, reject
		}
		v, e := identify(a.cfg, p, rs, dep)
		if e != nil {
			return s, reject
		}
		if role == "proxy" {
			s.Proxy = v
		} else {
			s.Backend = v
		}
	}
	if s.Proxy.Pod == "" || s.Backend.Pod == "" || s.Until <= bootTime() {
		return s, reject
	}
	return s, nil
}
func bindPeers(old lease, b binding, blue uint64, s snapshot, now uint64) (lease, error) {
	p, a := s.Proxy, s.Backend
	signature := hash([2]peer{p, a})
	if p.Role != "proxy" || a.Role != "backend" || !uid.MatchString(p.Pod) || !uid.MatchString(a.Pod) ||
		p.Pod == a.Pod || p.Pod == b.Pod || a.Pod == b.Pod || p.Deployment == a.Deployment ||
		p.ReplicaSet == a.ReplicaSet || p.Runtime == a.Runtime || p.Runtime == b.Runtime || a.Runtime == b.Runtime ||
		blue == 0 || p.IP == 0 || a.IP == 0 || blue == p.IP || blue == a.IP || p.IP == a.IP ||
		s.Until <= now || s.Until-now > uint64(peerTTL) ||
		(old.Blue != 0 && (old.Blue != blue || old.Peers != signature)) {
		return old.deny(), reject
	}
	if old.Withdrawn != 0 && (old.Grant != 2 || old.Child != b.Child || old.Runtime != hash(b.Runtime) ||
		old.Workload != id(b.Workload) || old.Pod != id(b.Pod) || old.Parent != b.Parent || old.Deadline <= now || old.PeersUntil <= now) {
		// Never resume a timed-out drain, even with fresh peer metadata.
		return old.deny(), reject
	}
	old.Peers, old.Blue, old.Proxy, old.Backend = signature, blue, p.IP, a.IP
	old.PeersUntil = s.Until
	old.ProxyUID, old.BackendUID = id(p.Pod), id(a.Pod)
	return old, nil
}

func phaseName(l lease, now uint64) string {
	if l.Withdrawn == 0 {
		return "initial"
	}
	if l.Grant == 2 && now < l.Deadline && now < l.PeersUntil {
		return "selective"
	}
	return "isolated"
}
