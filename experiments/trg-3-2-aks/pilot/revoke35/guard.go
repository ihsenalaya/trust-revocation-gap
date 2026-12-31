//go:build linux

package main

import (
	"context"
	"time"
	"trg31/agent/internal/fence32"
)

// This callback can only spend the existing grant in the direction of denial.
// decision32 must still validate both journal reads, the ATA and both channels.
type withdrawGuard35 struct {
	old           lease
	pod, dep, cid string
	deny          func(fence32.Record, string) error
}
type guardKey35 struct{}

func (g withdrawGuard35) eligible(c config, rec fence32.Record, now moment) bool {
	l := g.old
	return l.Grant == 1 && l.Pending == 0 && l.Generation > 0 && rec.Generation > l.Generation &&
		rec.Generation-l.Generation == 1 && rec.State == "REVOKED" && rec.Action == "quarantine" &&
		rec.Version > 0 && rec.Decided.UnixNano() > 0 && uint64(rec.Decided.UnixNano()) > l.Issued &&
		uint64(rec.Decided.UnixNano()) <= now.UTC && rec.Expires.UnixNano() > 0 &&
		uint64(rec.Expires.UnixNano()) > now.UTC && now.Boot > 0 && now.Boot < l.Deadline &&
		now.UTC < l.Expires && l.owns(c, g.pod, l.Parent) && l.Child != 0 && l.Child != l.Parent &&
		runtimeRE.MatchString(g.cid) && l.Runtime == hash(g.cid) &&
		uid.MatchString(g.dep) && id(g.dep) == l.Workload && rec.Binding.WorkloadUID == g.dep &&
		rec.Binding.AssessmentUID == text(l.Assessment) && rec.Binding.Image == c.Image && rec.Binding.Backend == "C"
}

// Called synchronously after the authenticated live GET and durable denial
// notice. An outdated event can neither grant nor extend an authorization.
func (s *service) guard35(ctx context.Context, doc cm) error {
	g, ok := ctx.Value(guardKey35{}).(withdrawGuard35)
	if !ok || g.old.Grant != 1 {
		return nil
	}
	cfg := s.proof.authority
	rec, err := cfg.Open(doc.Metadata.UID, doc.Data, time.Now())
	if err != nil || ctx.Err() != nil {
		return reject
	}
	if !g.eligible(s.cfg, rec, sample()) {
		return nil
	}
	return g.deny(rec, doc.Data["record"])
}

func (g withdrawGuard35) live(q *pins) error {
	var observed lease
	if q.readOnly || q.policy.Lookup(uint32(0), &observed) != nil || observed != g.old {
		return reject
	}
	cg, err := resolve(g.pod, g.cid)
	if err != nil {
		return err
	}
	defer cg.file.Close()
	if cg.parent != g.old.Parent || cg.child != g.old.Child {
		return reject
	}
	return nil
}

// The normal agent acquires and validates the pinned links before entering
// syncPod. Use its denial path and signed event stream, never an allow here.
func (s *service) guarded35(ctx context.Context, q *pins, l lease, pod, dep, cid string) context.Context {
	g := withdrawGuard35{old: l, pod: pod, dep: dep, cid: cid}
	g.deny = func(_ fence32.Record, _ string) error {
		if g.live(q) != nil || q.validate(l.Parent) != nil {
			return reject
		}
		return s.apply(q, l, l.deny(), "withdrawal_guard")
	}
	return context.WithValue(ctx, guardKey35{}, g)
}
