//go:build linux

package main

import (
	"context"
	"encoding/json"
	"strconv"
	"time"
	"trg31/agent/internal/fence32"
)

// This structure has no permission to update a grant. Only the original
// complete reconciliation can observe and approve a later decision.
type traceKey32 struct{}
type retryKey32 struct{}
type getTrace32 struct {
	Step   string `json:"step"`
	Before uint64 `json:"before_ns"`
	After  uint64 `json:"after_ns"`
	OK     bool   `json:"ok"`
}
type retryGate32 struct {
	seq, prior, floor, until uint64
	digest                   [32]byte
	identity                 [32]byte
}
type readTrace32 struct {
	Stage string       `json:"stage"`
	Start uint64       `json:"start_ns"`
	End   uint64       `json:"end_ns"`
	From  uint64       `json:"retry_of,omitempty"`
	Gets  []getTrace32 `json:"gets"`
	// Unexported. Never serialize or authorize from a cached response.
	gate                                   retryGate32
	guard                                  retryGate32
	assessment, workload, anchor, decision [40]byte
	seenCount                              int
	blocked, transient                     bool
}

func trace32(ctx context.Context) *readTrace32 {
	d, _ := ctx.Value(traceKey32{}).(*readTrace32)
	return d
}
func identity32(l lease) [32]byte {
	return hash([]any{l.Version, l.Scope, l.Image, l.Boot, l.Pod, l.Parent, l.Child, l.Runtime, l.Assessment, l.Workload, l.Anchor, l.Decision})
}
func startTrace32(ctx context.Context, l lease) *readTrace32 {
	g, _ := ctx.Value(retryKey32{}).(retryGate32)
	return &readTrace32{
		Stage: "first", Start: mono(), From: g.seq, guard: g,
		assessment: l.Assessment, workload: l.Workload, anchor: l.Anchor, decision: l.Decision,
		gate: retryGate32{prior: l.Generation, until: l.Deadline},
	}
}
func (d *readTrace32) stage(s string) {
	if d != nil {
		d.Stage = s
	}
}
func (d *readTrace32) attach(event map[string]any, reason string) {
	// No extra stdout/stderr lines, preserving the original signed stream.
	if d != nil && (d.From != 0 || reason == "decision_unavailable") {
		event["read32"] = d
	}
}
func readError32(ctx context.Context, label string, transient bool) {
	if d := trace32(ctx); d != nil {
		d.Stage += "_" + label
		d.transient = transient
	}
}
func repeatName32(name string) string {
	if name == "trg31-decision" {
		return "decision_again"
	}
	return "anchor_again"
}
func journalName32(ctx context.Context) string {
	if d := trace32(ctx); d != nil && len(d.Gets) > 0 {
		return "journal_again"
	}
	return "journal"
}

// Actual outer bounds of each GET attempt on CLOCK_MONOTONIC, including
// the case where the historic API helper returns (0,0,error).
func (a *api) read32(ctx context.Context, step, route string, out any) (uint64, uint64, error) {
	d := trace32(ctx)
	if d == nil {
		return a.get(ctx, route, out)
	}
	d.stage(step)
	before := mono()
	lo, hi, e := a.get(ctx, route, out)
	d.Gets = append(d.Gets, getTrace32{step, before, mono(), e == nil})
	return lo, hi, e
}

// Called only after c.Open authenticates a journal read. Do not retry on
// denial, authority mismatch, insufficient freshness or conflicting proofs.
func (d *readTrace32) seen(rec fence32.Record, raw string, now time.Time) {
	if d == nil {
		return
	}
	d.seenCount++
	if rec.State != "TRUSTED" || rec.Generation < d.gate.prior || rec.Generation < d.gate.floor ||
		rec.Binding.AssessmentUID != text(d.assessment) || rec.Binding.WorkloadUID != text(d.workload) ||
		rec.Decided.After(now) || !rec.Expires.After(now.Add(5*time.Millisecond)) {
		d.blocked = true
		return
	}
	digest := hash(raw)
	if d.gate.floor == rec.Generation && d.gate.digest != digest {
		d.blocked = true
		return
	}
	d.gate.floor = rec.Generation
	d.gate.digest = digest
}

// A non-atomic publication is an observation to repeat, not a proof.
// Limit such hints to the two already-bound channel identities.
func (d *readTrace32) mixed(c config, m, anchor cm) {
	if d == nil {
		return
	}
	d.Stage = "channel_fence"
	var doc struct {
		Generation uint64
		State      string
	}
	g, e := strconv.ParseUint(m.Data["generation"], 10, 64)
	if e == nil && g != 0 && json.Unmarshal([]byte(anchor.Data["record"]), &doc) == nil && doc.State == "TRUSTED" && doc.Generation != 0 && g != doc.Generation &&
		valid(anchor.Metadata, c.Namespace, "trg31-anchor") && valid(m.Metadata, c.Namespace, "trg31-decision") &&
		anchor.Metadata.UID == text(d.anchor) && m.Metadata.UID == text(d.decision) &&
		len(anchor.Metadata.OwnerReferences) == 0 && len(m.Metadata.OwnerReferences) == 0 &&
		m.Data["assessmentUID"] == text(d.assessment) && m.Data["workloadUID"] == text(d.workload) &&
		m.Data["state"] == "TRUSTED" && len(anchor.Data) == 1 && len(m.Data) == 9 &&
		min(g, doc.Generation) >= d.gate.prior && max(g, doc.Generation) <= d.gate.floor {
		d.Stage = "channel_mixed"
		d.transient = true
	}
}
func (d *readTrace32) changed(c config, old, fresh cm) {
	if d == nil {
		return
	}
	d.Stage = repeatName32(old.Metadata.Name) + "_invalid"
	expected := d.anchor
	var before, after struct{ State string }
	if old.Metadata.Name == "trg31-decision" {
		expected = d.decision
		if fresh.Data["state"] != "TRUSTED" || old.Data["state"] != "TRUSTED" {
			return
		}
	} else if json.Unmarshal([]byte(old.Data["record"]), &before) != nil ||
		json.Unmarshal([]byte(fresh.Data["record"]), &after) != nil ||
		before.State != "TRUSTED" || after.State != "TRUSTED" {
		return
	}
	if valid(fresh.Metadata, c.Namespace, old.Metadata.Name) && fresh.Metadata.UID == text(expected) &&
		fresh.Metadata.UID == old.Metadata.UID && fresh.Metadata.ResourceVersion != old.Metadata.ResourceVersion &&
		len(fresh.Metadata.OwnerReferences) == 0 {
		d.Stage = repeatName32(old.Metadata.Name) + "_changed"
		d.transient = true
	}
}
func (d *readTrace32) bracket(a, b cm, r response, ctxErr error) {
	if d == nil {
		return
	}
	switch {
	case ctxErr != nil:
		d.Stage = "cancelled"
	case d.seenCount != 2:
		d.Stage = "second_auth"
	case d.blocked || r.Data["state"] != "TRUSTED" || r.UID != text(d.decision) || r.Anchor != text(d.anchor):
		d.Stage = "authority"
	case a.Metadata.ResourceVersion != b.Metadata.ResourceVersion && hash(a.Data) != hash(b.Data):
		d.Stage = "journal_changed"
		d.transient = true
	case a.Metadata.ResourceVersion == b.Metadata.ResourceVersion && hash(a.Data) == hash(b.Data) &&
		b.Data["record"] != r.Record && r.UID == text(d.decision) && r.Anchor == text(d.anchor) && r.Data["state"] == "TRUSTED":
		g, e := strconv.ParseUint(r.Data["generation"], 10, 64)
		d.Stage = "record_mismatch"
		if e == nil && g >= d.gate.prior && g < d.gate.floor {
			d.Stage = "channel_behind"
			d.transient = true
		}
	default:
		d.Stage = "authority"
	}
}

func (d *readTrace32) afterClose(h *pendingHint32, old lease, seq uint64, closeErr error) retryGate32 {
	if d == nil || d.From != 0 || d.Stage == "floor" || !d.transient || d.blocked ||
		!h.single || h.until != 0 || closeErr != nil || seq == 0 ||
		old.Grant != 1 || old.Pending != 0 || old.Generation == 0 || d.gate.prior != old.Generation ||
		old.Deadline == 0 || d.gate.until != old.Deadline {
		return retryGate32{}
	}
	// Grant is already zero: every promotion requires a strictly greater
	// generation. The old deadline is a cap on I/O, never on a new proof.
	out := d.gate
	out.seq = seq
	out.identity = identity32(old)
	h.until = out.until
	return out
}
func (g retryGate32) recheck(h pendingHint32, ctx context.Context, tick time.Time, boot func() uint64, cycle func(context.Context) error) error {
	if g.seq == 0 {
		return h.recheck(ctx, tick, boot, cycle)
	}
	if g.until != h.until || g.prior == 0 {
		return reject
	}
	return h.recheck(ctx, tick, boot, func(ctx context.Context) error {
		return cycle(context.WithValue(ctx, retryKey32{}, g))
	})
}

// This is an extra veto, after verifyJournal, remember and transition.
// It cannot turn a rejection into a grant.
func (d *readTrace32) grantOK(old, next lease, r response, now uint64) bool {
	if d == nil || d.From == 0 {
		return true
	}
	g := d.guard
	return g.seq == d.From && old.Generation == g.prior && old.Grant == 0 && old.Pending == 0 &&
		old.Deadline == g.until && now > 0 && now < g.until && now < next.Deadline &&
		identity32(old) == g.identity && identity32(next) == g.identity &&
		next.Generation > old.Generation && next.Generation >= g.floor &&
		(next.Generation != g.floor || hash(r.Record) == g.digest) &&
		d.seenCount == 2 && !d.blocked && d.Stage == "verified" &&
		d.gate.floor == next.Generation && d.gate.digest == hash(r.Record)
}
