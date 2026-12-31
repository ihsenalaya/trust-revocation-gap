//go:build linux

package main

import (
	"context"
	"encoding/json"
	"sync"
)

// Scope this path to a withdrawal already authenticated by service.notice.
// Never use a watch event or a cached record in place of a GET.
func (a *api) afterNotice(ctx context.Context, first cm) (assessment, response, error) {
	var record struct{ State string }
	if json.Unmarshal([]byte(first.Data["record"]), &record) != nil {
		return assessment{}, response{}, reject
	}
	if record.State != "REVOKED" {
		return a.decision(ctx)
	}
	return a.withdraw34(ctx, a.read32)
}

type getter34 func(context.Context, string, string, any) (uint64, uint64, error)
type item34 struct {
	step, route string
	out         any
}

// Each request has private trace state. Only the single writer merges it.
// Wait for the entire wave before checking versions or issuing any repeat.
func batch34(ctx context.Context, get getter34, items ...item34) (uint64, uint64, error) {
	if len(items) < 1 || len(items) > 3 || ctx.Err() != nil {
		return 0, 0, reject
	}
	type result struct {
		trace  readTrace32
		lo, hi uint64
		err    error
	}
	var results [3]result
	var wg sync.WaitGroup
	ioctx, stop := context.WithCancel(ctx)
	defer stop()
	for i, job := range items {
		wg.Add(1)
		go func(i int, job item34) {
			defer wg.Done()
			x := &results[i]
			x.lo, x.hi, x.err = get(context.WithValue(ioctx, traceKey32{}, &x.trace), job.step, job.route, job.out)
			if x.err != nil {
				stop()
			}
		}(i, job)
	}
	wg.Wait()
	parent := trace32(ctx)
	invalid := ctx.Err() != nil
	for i := range items {
		r := &results[i]
		if parent != nil {
			parent.Gets = append(parent.Gets, r.trace.Gets...)
		}
		if r.err != nil || r.lo == 0 || r.hi < r.lo {
			invalid = true
		}
	}
	if invalid {
		if parent != nil {
			parent.stage("withdraw_read_failed")
			parent.blocked = true
		}
		return 0, 0, reject
	}
	return results[0].lo, results[0].hi, nil
}

func (a *api) withdraw34(ctx context.Context, get getter34) (assessment, response, error) {
	c := a.cfg
	var ata assessment
	var m, anchor, m2, anchor2 cm
	path := "/apis/trust.trustgap.io/v1alpha1/namespaces/" + c.Namespace + "/artifacttrustassessments/" + c.Assessment
	prefix := a.base() + "configmaps/"
	ch, an := prefix+"trg31-decision"+idleSuffix32, prefix+"trg31-anchor"+idleSuffix32
	begin, end, err := batch34(ctx, get, item34{"ata", path, &ata}, item34{"decision", ch, &m}, item34{"anchor", an, &anchor})
	if err != nil || !validAssessment34(c, ata) || m.Data["state"] != "REVOKED" || !fenced(c, ata, m, anchor) {
		return assessment{}, response{}, reject
	}
	_, _, err = batch34(ctx, get, item34{"decision_again", ch, &m2}, item34{"anchor_again", an, &anchor2})
	if err != nil || !unchanged(c, m, m2) || !unchanged(c, anchor, anchor2) ||
		!fenced(c, ata, m2, anchor2) || ctx.Err() != nil {
		return assessment{}, response{}, reject
	}
	// decision32 still performs the closing authenticated GET, version and
	// signature checks, and replaces both time bounds with the journal bounds.
	return ata, response{m.Metadata.UID, m.Data, begin, end, anchor.Metadata.UID, anchor.Data["record"]}, nil
}
