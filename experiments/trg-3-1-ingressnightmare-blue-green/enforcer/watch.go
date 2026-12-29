//go:build linux

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Authority is the authenticated, RBAC-restricted anchor, not an ingress
// admission request. No HTTP body is inspected by the packet programs.
type anchorRecord struct {
	Binding                                                           struct{ Backend, AssessmentUID, WorkloadUID, Image, SpecHash string }
	Generation                                                        uint64
	Version                                                           int64
	State, Issued, Decided, Expires, Withdrawn, DrainUntil, Isolation string
}
type update struct {
	Source              string
	Map                 cm
	Record              anchorRecord
	Requested, Received uint64
}

func parseUpdate(c config, m cm, lo, hi uint64) (update, error) {
	u := update{Source: "GET", Map: m, Requested: lo, Received: hi}
	if !valid(m.Metadata, c.Namespace, "trg31-anchor-blue") || len(m.Metadata.OwnerReferences) != 0 ||
		len(m.Data) != 1 || json.Unmarshal([]byte(m.Data["record"]), &u.Record) != nil || lo == 0 || hi < lo {
		return u, reject
	}
	l := m.Metadata.Labels
	r := u.Record
	if r.Generation == 0 || r.Binding.Image != c.Image || r.Binding.Backend != c.Mode ||
		!uid.MatchString(r.Binding.AssessmentUID) || !uid.MatchString(r.Binding.WorkloadUID) ||
		len(l) != 4 || l[selector] != "blue" || l["trg31.io/assessment"] != r.Binding.AssessmentUID ||
		l["trg31.io/workload"] != r.Binding.WorkloadUID || l["trg31.io/manager"] != "controller31" {
		return u, reject
	}
	if r.State == "TRUSTED" && r.Isolation == "open" && r.Withdrawn == "" && r.DrainUntil == "" {
		return u, nil
	}
	if r.State != "REVOKED" || (r.Isolation != "drain" && r.Isolation != "full") {
		return u, reject
	}
	return u, nil
}

// Only the first authoritative withdrawal may convert a still-open lease
// into selective service. A duplicate cannot move either deadline. A new
// withdrawal generation can tighten an existing drain but never reopen it.
func withdraw(old lease, u update, at moment) lease {
	l := old.deny()
	r := u.Record
	w, e := date(r.Withdrawn)
	until, e2 := date(r.DrainUntil)
	issued, e3 := date(r.Decided)
	expiry, e4 := date(r.Expires)
	if l.Withdrawn == 0 {
		l.Withdrawn = w
		if w == 0 {
			l.Withdrawn = 1
		}
	}
	if old.Anchor != id(u.Map.Metadata.UID) || old.Workload != id(r.Binding.WorkloadUID) ||
		old.Assessment != id(r.Binding.AssessmentUID) || r.State != "REVOKED" || r.Generation < old.Generation ||
		r.Version < 1 || e != nil || e2 != nil || e3 != nil || e4 != nil || w != l.Withdrawn || w > at.UTC ||
		until < w || until-w > uint64(14*time.Second) {
		return l
	}
	proof := hash(u.Map.Data)
	if r.Generation == old.Generation {
		if old.Withdrawn == w && old.Proof == proof && old.Until == until && old.Deadline > at.Boot && old.PeersUntil > at.Boot {
			return old
		}
		return l
	}
	l.Received, l.Requested = u.Received, u.Requested
	l.Generation, l.Issued, l.Expires, l.Until = r.Generation, issued, expiry, until
	l.Proof = proof
	l.Deadline = at.Boot
	if old.Withdrawn != 0 || old.Grant != 1 || old.Pending != 0 || old.Deadline <= at.Boot || old.PeersUntil <= at.Boot ||
		old.Blue == 0 || old.Proxy == 0 || old.Backend == 0 || old.Child == 0 || r.Isolation != "drain" ||
		until <= at.UTC || at.Boot > ^uint64(0)-(until-at.UTC) {
		return l
	}
	l.Grant = 2
	l.Deadline = at.Boot + (until - at.UTC)
	return l
}

func (s *service) received(u update) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.Record.State == "TRUSTED" {
		if s.withdrawn {
			return reject
		}
		return nil
	}
	s.withdrawn = true
	return s.cut(&u)
}

// Caller holds the commit lock. Update every local Pod before writing
// telemetry, even if a different Pod is missing or its pins are invalid.
func (s *service) cut(u *update) error {
	dirs, e := os.ReadDir(pinBase)
	if e != nil {
		return e
	}
	type notice struct {
		p      *pins
		l      lease
		hi     uint64
		reason string
	}
	var messages []notice
	failed := false
	for _, d := range dirs {
		if !d.IsDir() || !uid.MatchString(d.Name()) {
			continue
		}
		q, old, e := acquire(s.spec, s.cfg, d.Name(), false)
		if e != nil {
			failed = true
			continue
		}
		next, reason := old.deny(), "watch_unavailable"
		if u != nil {
			next = withdraw(old, *u, sample())
			reason = "withdrawal"
		}
		if next == old {
			q.close()
			continue
		}
		active, hi, e := q.replace(next)
		if e != nil {
			q.close()
			failed = true
			continue
		}
		messages = append(messages, notice{q, active, hi, reason})
	}
	for _, n := range messages {
		if s.emit(n.p, n.l, n.hi, true, n.reason, u) != nil {
			failed = true
		}
		n.p.close()
	}
	if failed {
		return reject
	}
	return nil
}

func (s *service) ready(ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchLive = ok
	s.metrics.watch(ok)
	if !ok {
		_ = s.cut(nil)
	}
}
func (s *service) listenAnchor(ctx context.Context) error {
	a := s.api
	var m cm
	lo, hi, e := a.get(ctx, a.base()+"configmaps/trg31-anchor-blue", &m)
	if e != nil {
		return e
	}
	u, e := parseUpdate(s.cfg, m, lo, hi)
	if e != nil || s.received(u) != nil {
		return reject
	}
	params := url.Values{"fieldSelector": {"metadata.name=trg31-anchor-blue"}, "resourceVersion": {m.Metadata.ResourceVersion}, "watch": {"true"}, "allowWatchBookmarks": {"true"}}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://kubernetes.default.svc"+a.base()+"configmaps?"+params.Encode(), nil)
	if e != nil {
		return e
	}
	token, e := os.ReadFile(sa + "token")
	if e != nil || len(token) == 0 {
		return reject
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Accept", "application/json")
	h := *a.client
	h.Timeout = 0
	start := mono()
	out, e := h.Do(req)
	if e != nil {
		return e
	}
	defer out.Body.Close()
	if out.StatusCode != http.StatusOK {
		return reject
	}
	s.ready(true)
	dec := json.NewDecoder(out.Body)
	for {
		var event struct {
			Type   string
			Object cm
		}
		if e = dec.Decode(&event); e != nil {
			return e
		}
		if event.Type == "BOOKMARK" {
			continue
		}
		if event.Type != "MODIFIED" && event.Type != "ADDED" {
			return reject
		}
		u, e = parseUpdate(s.cfg, event.Object, start, mono())
		u.Source = "WATCH"
		if e != nil || s.received(u) != nil {
			return reject
		}
	}
}

func (s *service) watch(ctx context.Context) {
	for ctx.Err() == nil {
		call, cancel := context.WithTimeout(ctx, 10*time.Minute)
		_ = s.listenAnchor(call)
		cancel()
		s.ready(false)
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (a *api) readWithdrawal(ctx context.Context) (update, error) {
	var m cm
	lo, hi, e := a.get(ctx, a.base()+"configmaps/trg31-anchor-blue", &m)
	if e != nil {
		return update{}, e
	}
	u, e := parseUpdate(a.cfg, m, lo, hi)
	if e != nil || u.Record.State != "REVOKED" {
		return update{}, reject
	}
	return u, nil
}
