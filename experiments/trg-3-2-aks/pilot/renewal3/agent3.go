//go:build linux

package main

import (
	"encoding/json"
	"maps"
	"strconv"
	"time"

	"trg31/agent/internal/fence32"
)

// The first observation remains immediate. Pick a sub-second offset for
// the following observation, then keep the one-second monotonic cadence.
func firstSlot32(now time.Time) time.Time {
	wait := 650*time.Millisecond - time.Duration(now.Nanosecond())
	if wait <= 0 {
		wait += time.Second
	}
	return now.Add(wait)
}
func advanceSlot32(due, now time.Time) time.Time {
	next := due.Add(time.Second)
	if !next.After(now) {
		return firstSlot32(now)
	}
	return next
}

// Only a hint to start the pre-existing single extra cycle after verified
// denial. The unsigned candidate becomes an additional veto on that cycle.
// It never advances the durable floor and is never used as an authority.
func (d *readTrace32) ahead32(c config, decision, anchor cm, now time.Time) bool {
	if d.From != 0 || d.blocked || d.seenCount != 1 || d.gate.prior == 0 ||
		d.gate.prior != d.gate.floor || d.gate.prior == ^uint64(0) ||
		d.gate.digest != hash(d.authenticated) || len(anchor.Data) != 1 ||
		!valid(decision.Metadata, c.Namespace, "trg31-decision") ||
		!valid(anchor.Metadata, c.Namespace, "trg31-anchor") ||
		decision.Metadata.UID != text(d.decision) || anchor.Metadata.UID != text(d.anchor) ||
		decision.Metadata.UID == anchor.Metadata.UID {
		return false
	}
	var prev, candidate fence32.Record
	raw := anchor.Data["record"]
	if len(raw) > 8192 || json.Unmarshal([]byte(d.authenticated), &prev) != nil ||
		json.Unmarshal([]byte(raw), &candidate) != nil {
		return false
	}
	canonical, e := json.Marshal(candidate)
	if e != nil || string(canonical) != raw || prev.Binding.Backend != "C" ||
		prev.Binding.Image != c.Image || prev.Binding.AssessmentUID != text(d.assessment) ||
		prev.Binding.WorkloadUID != text(d.workload) || prev.State != "TRUSTED" ||
		prev.Generation != d.gate.prior || !prev.Expires.After(now.Add(5*time.Millisecond)) ||
		candidate.Binding != prev.Binding || candidate.Generation != prev.Generation+1 ||
		candidate.Version <= prev.Version || candidate.State != "TRUSTED" || candidate.Action != "" ||
		candidate.KeyPin != prev.KeyPin || !candidate.Issued.After(prev.Issued) ||
		!candidate.Decided.After(prev.Decided) || candidate.Decided.Before(candidate.Issued) ||
		candidate.Decided.After(now) || !candidate.Expires.After(now.Add(5*time.Millisecond)) ||
		candidate.Expires.Sub(candidate.Issued) > maxTTL {
		return false
	}
	for _, m := range []metadata{decision.Metadata, anchor.Metadata} {
		l := m.Labels
		if len(m.OwnerReferences) != 0 || len(l) != 4 || l[selector] != c.Workload ||
			l["trg31.io/assessment"] != text(d.assessment) || l["trg31.io/workload"] != text(d.workload) ||
			l["trg31.io/manager"] != "controller31" {
			return false
		}
	}
	data := map[string]string{"assessmentUID": text(d.assessment), "workloadUID": text(d.workload), "image": c.Image,
		"backend": "C", "state": "TRUSTED", "generation": strconv.FormatUint(prev.Generation, 10),
		"operational": "applied", "decidedAt": prev.Decided.UTC().Format(time.RFC3339Nano),
		"expiresAt": prev.Expires.UTC().Format(time.RFC3339Nano)}
	if !maps.Equal(data, decision.Data) {
		return false
	}
	delete(data, "operational")
	return d.priorProof == hash(struct {
		Record string
		Data   map[string]string
	}{d.authenticated, data})
}
