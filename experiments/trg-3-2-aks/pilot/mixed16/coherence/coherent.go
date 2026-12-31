//go:build linux

package main

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"strconv"
	"time"
	"trg31/agent/internal/fence32"
)

// Not an allowance. Only the complete post-denial cycle can make the
// authenticated successor eligible. The old map entry is never renewed.
type earlyKey32 struct{}
type earlyMixed32 struct {
	Journal       uint64 `json:"journal_generation"`
	Decision      uint64 `json:"decision_generation"`
	JournalRecord string `json:"journal_record_sha256"`
	AnchorRecord  string `json:"anchor_record_sha256"`
	DecisionData  string `json:"decision_data_sha256"`
	JournalData   string `json:"journal_data_sha256"`
}

func mapHash32(m map[string]string) string {
	h := hash(m)
	return hex.EncodeToString(h[:])
}

func (d *readTrace32) coherentHint(c config, m, anchor cm, now time.Time) *earlyMixed32 {
	l := d.prev
	if d.From != 0 || d.blocked || d.seenCount != 1 || d.Stage != "channel_mixed" ||
		l.Pending != 0 || l.Grant != 1 || l.Generation == 0 || l.Generation == ^uint64(0) ||
		!l.owns(c, text(l.Pod), l.Parent) || l.Deadline == 0 || l.Deadline != d.gate.until ||
		d.gate.prior != l.Generation || d.gate.floor != l.Generation+1 ||
		len(d.journalHash) != 64 || d.authenticated == "" || d.gate.digest != hash(d.authenticated) ||
		d.gate.ahead != ([32]byte{}) || len(anchor.Data) != 1 || anchor.Data["record"] != d.authenticated ||
		m.Metadata.UID != text(l.Decision) || anchor.Metadata.UID != text(l.Anchor) || l.Anchor == l.Decision ||
		!valid(m.Metadata, c.Namespace, "trg31-decision"+idleSuffix32) ||
		!valid(anchor.Metadata, c.Namespace, "trg31-anchor"+idleSuffix32) {
		return nil
	}
	for _, md := range []metadata{m.Metadata, anchor.Metadata} {
		labels := md.Labels
		if len(md.OwnerReferences) != 0 || len(labels) != 4 || labels[selector] != c.Workload ||
			labels["trg31.io/assessment"] != text(l.Assessment) || labels["trg31.io/workload"] != text(l.Workload) ||
			labels["trg31.io/manager"] != "controller31" {
			return nil
		}
	}
	var next fence32.Record
	cutoff := now.Add(5 * time.Millisecond)
	if json.Unmarshal([]byte(d.authenticated), &next) != nil || next.State != "TRUSTED" || next.Action != "" ||
		next.Generation != d.gate.floor || next.Binding.Backend != "C" || next.Binding.Image != c.Image ||
		next.Binding.WorkloadUID != text(l.Workload) || next.Binding.AssessmentUID != text(l.Assessment) ||
		!next.Decided.After(time.Unix(0, int64(l.Issued))) || next.Decided.After(now) ||
		!next.Expires.After(cutoff) || !time.Unix(0, int64(l.Expires)).After(cutoff) {
		return nil
	}
	expected := map[string]string{"assessmentUID": text(l.Assessment), "workloadUID": text(l.Workload), "image": c.Image,
		"backend": "C", "state": "TRUSTED", "generation": strconv.FormatUint(l.Generation, 10),
		"operational": "applied", "decidedAt": time.Unix(0, int64(l.Issued)).UTC().Format(time.RFC3339Nano),
		"expiresAt": time.Unix(0, int64(l.Expires)).UTC().Format(time.RFC3339Nano)}
	if !maps.Equal(expected, m.Data) {
		return nil
	}
	return &earlyMixed32{next.Generation, l.Generation, fence32.SHA(d.authenticated),
		fence32.SHA(anchor.Data["record"]), mapHash32(m.Data), d.journalHash}
}
