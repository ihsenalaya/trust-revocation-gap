//go:build linux

package main

import (
	"context"
	"sync"
	"time"
)

// A prior name is only a routing hint. A hint has no authorization state.
// All four replies are acquired again within one single-writer cycle.
type route36 struct{ pod, rsName, rsUID, dep string }
type notified36 struct{}
type verified36 struct{}
type reads36 struct {
	pods    []pod
	rs, dep workload
	journal cm
	lookups [3]getTrace32
	trace   readTrace32
	used    bool
}

// No shared mutable trace across HTTP requests. All children are joined on
// failure, and no partial set may be given to the publication path.
func together36(ctx context.Context, jobs [4]func(context.Context) error) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for _, req := range jobs {
		wg.Add(1)
		go func(get func(context.Context) error) {
			defer wg.Done()
			if get(child) != nil {
				cancel()
			}
		}(req)
	}
	wg.Wait()
	if child.Err() != nil {
		return reject
	}
	return nil
}

func (x *reads36) validate(c config, h route36) bool {
	if len(x.pods) != 1 {
		return false
	}
	p := x.pods[0]
	if p.Metadata.UID != h.pod || !validSpec(p, c) || !validateOwners(p, x.rs, x.dep, c) ||
		x.rs.Metadata.Name != h.rsName || x.rs.Metadata.UID != h.rsUID || x.dep.Metadata.UID != h.dep {
		return false
	}
	gate, _, e := running(p, c)
	return e == nil && !gate
}

func (s *service) select36(ctx context.Context, wake bool) (context.Context, []pod, error) {
	hint := s.route36
	a := s.api
	serial := func() (context.Context, []pod, error) {
		pods, e := a.list(ctx)
		return ctx, pods, e
	}
	if !wake || !nameOK(hint.rsName) || !uid.MatchString(hint.rsUID) ||
		!uid.MatchString(hint.pod) || !uid.MatchString(hint.dep) {
		return serial()
	}
	x := new(reads36)
	base := "/apis/apps/v1/namespaces/" + a.cfg.Namespace + "/"
	scope := s.proof.authority
	timed := func(i int, label string, get func(context.Context) error) func(context.Context) error {
		return func(child context.Context) error {
			start := mono()
			err := get(child)
			x.lookups[i] = getTrace32{label, start, mono(), err == nil}
			return err
		}
	}
	err := together36(ctx, [4]func(context.Context) error{
		timed(0, "pods", func(c context.Context) error { var e error; x.pods, e = a.list(c); return e }),
		timed(1, "replicaset", func(c context.Context) error { _, _, e := a.get(c, base+"replicasets/"+hint.rsName, &x.rs); return e }),
		timed(2, "deployment", func(c context.Context) error {
			_, _, e := a.get(c, base+"deployments/"+a.cfg.Workload, &x.dep)
			return e
		}),
		func(c context.Context) error {
			var e error
			x.journal, _, e = a.journal(context.WithValue(c, traceKey32{}, &x.trace), scope)
			return e
		},
	})
	if err != nil || !x.validate(s.cfg, hint) || len(x.trace.Gets) != 1 {
		s.route36 = route36{}
		return ctx, nil, reject
	}
	rec, e := scope.Open(x.journal.Metadata.UID, x.journal.Data, time.Now())
	if e != nil || ctx.Err() != nil {
		return ctx, nil, reject
	}
	// Never permit a grant from the parallel batch. A stale wake followed
	// by a different kind of decision requires an entirely fresh cycle.
	if rec.State != "REVOKED" {
		return serial()
	}
	if rec.Binding.AssessmentUID == "" || rec.Binding.WorkloadUID != hint.dep {
		return ctx, nil, reject
	}
	return context.WithValue(ctx, verified36{}, x), x.pods, nil
}

func (s *service) owner36(ctx context.Context, p pod) (string, error) {
	if x, ok := ctx.Value(verified36{}).(*reads36); ok {
		if !x.validate(s.cfg, s.route36) || p.Metadata.UID != s.route36.pod {
			return "", reject
		}
		return x.dep.Metadata.UID, nil
	}
	dep, e := s.api.owner(ctx, p)
	if e == nil {
		ref, err := owned(p.Metadata, "ReplicaSet")
		if err != nil {
			return "", reject
		}
		s.route36 = route36{p.Metadata.UID, ref.Name, ref.UID, dep}
	}
	return dep, e
}

// The signed document may be consumed only once. The closing read and
// every retry go to the server. No GET is replaced by a watch payload.
func (s *service) first36(ctx context.Context) (cm, uint64, error) {
	x, ok := ctx.Value(verified36{}).(*reads36)
	if ok && !x.used {
		x.used = true
		d := trace32(ctx)
		if d == nil || len(d.Gets) != 0 || len(x.trace.Gets) != 1 || ctx.Err() != nil {
			return cm{}, 0, reject
		}
		g := x.trace.Gets[0]
		if g.Step != "journal" || !g.OK || g.Before >= g.After {
			return cm{}, 0, reject
		}
		d.Gets = append(d.Gets, g)
		d.stage("journal")
		return x.journal, g.Before, nil
	}
	begin := mono()
	doc, _, e := s.api.journal(ctx, s.proof.authority)
	return doc, begin, e
}
