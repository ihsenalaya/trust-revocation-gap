// SPDX-License-Identifier: Apache-2.0
// Read-only exercise of the decision check shared with admission32.go.
// This executable has no Kubernetes client, signing key or network calls.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"strings"
	"time"

	"trg32/reader/internal/fence32"
)

const schema = "trg32-decision-reader/v1"
const ns = "trg31-hc-a"

type request struct {
	Scope            fence32.Config
	Old              map[string]string
	WithdrawalSHA256 string
	Generation       uint64
	RV               string
}
type record map[string]any

func mounted() (map[string]string, error) {
	m := map[string]string{}
	for _, name := range []string{"record", "signature"} {
		f, e := os.Open("/journal/" + name)
		if e != nil {
			return nil, e
		}
		raw, e := io.ReadAll(io.LimitReader(f, 8193))
		f.Close()
		if e != nil || len(raw) == 0 || len(raw) > 8192 {
			return nil, fence32.Err
		}
		m[name] = string(raw)
	}
	return m, nil
}

func check(q request, first, last map[string]string, now time.Time) (record, error) {
	c := q.Scope
	if c.Namespace != "trg31-hc-u" || c.Workload != "p14-work" || c.JournalNamespace != ns || !strings.HasPrefix(c.JournalName, "p14-v32") ||
		c.Backend != "B" || q.RV == "" || q.Generation < 2 || !maps.Equal(first, last) ||
		fence32.SHA(first["record"]) != q.WithdrawalSHA256 {
		return nil, fence32.Err
	}
	old, e := c.Open(c.JournalUID, q.Old, now)
	if e != nil || old.State != "TRUSTED" {
		return nil, fence32.Err
	}
	live, e := c.Open(c.JournalUID, first, now)
	if e != nil || live.State != "REVOKED" || live.Action != "evict" || live.Generation != q.Generation ||
		old.Binding != live.Binding || old.Generation+1 != live.Generation || old.Version >= live.Version ||
		!old.Decided.Before(live.Decided) || !old.Issued.Before(live.Issued) {
		return nil, fence32.Err
	}

	// Offline historical positive control, explicitly evaluated only at its
	// recorded decision time. All current checks below use the real Pod clock.
	then, e := c.Verify(c.JournalUID, q.Old, q.Old["record"], old.Decided)
	if e != nil || then.Generation != old.Generation {
		return nil, fence32.Err
	}
	// A signed withdrawal remains a withdrawal after its grant horizon.
	matched, e := c.VerifyDecision(c.JournalUID, last, last["record"], now)
	if e != nil || matched.State != "REVOKED" || matched.Generation != live.Generation {
		return nil, fence32.Err
	}
	// Identical signed input, UID, real time and live journal. Only the supplied
	// anchor differs. A mismatch must fail even though the current entry opens.
	_, mismatch := c.VerifyDecision(c.JournalUID, last, q.Old["record"], now)
	_, replay := c.Verify(c.JournalUID, last, q.Old["record"], now)
	_, withdrawn := c.Verify(c.JournalUID, last, last["record"], now)
	_, oldNow := c.Verify(c.JournalUID, q.Old, q.Old["record"], now)
	verdict := "PASS"
	if mismatch == nil || replay == nil || withdrawn == nil {
		verdict = "FAIL"
	}
	return record{
		"schema": schema, "verdict": verdict, "scope_sha256": c.ScopeHash(), "rv_sha256": fence32.SHA(q.RV),
		"old_sha256": then.RecordSHA256, "old_generation": old.Generation,
		"withdrawal_sha256": matched.RecordSHA256, "generation": live.Generation,
		"old_valid_at_issue": true, "old_fresh_now": oldNow == nil, "live_revocation_authenticated": true,
		"mismatch_rejected": mismatch != nil, "replay_rejected": replay != nil, "withdrawal_disallows": withdrawn != nil,
		"checked_utc": now.UTC().Format(time.RFC3339Nano),
	}, nil
}

func read() (record, error) {
	if os.Geteuid() != 10001 || os.Getpid() != 1 || os.Getenv("NS") != ns || os.Getenv("POD_UID") == "" ||
		os.Getenv("RUN") == "" || os.Getenv("NODE") == "" {
		return nil, fence32.Err
	}
	if _, e := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); !os.IsNotExist(e) {
		return nil, fence32.Err
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || strings.TrimSpace(string(boot)) != os.Getenv("BOOT_ID") {
		return nil, fence32.Err
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(os.Getenv("READER_INPUT"))
	if e != nil || len(raw) > 16384 {
		return nil, fence32.Err
	}
	var q request
	if json.Unmarshal(raw, &q) != nil {
		return nil, fence32.Err
	}
	one, e := mounted()
	if e != nil {
		return nil, e
	}
	two, e := mounted()
	if e != nil {
		return nil, e
	}
	out, e := check(q, one, two, time.Now().UTC())
	if e != nil {
		return nil, e
	}
	out["boot_sha256"] = fence32.SHA(os.Getenv("BOOT_ID"))
	out["node_sha256"] = fence32.SHA(os.Getenv("NODE"))
	out["pod_uid"] = os.Getenv("POD_UID")
	out["run"] = os.Getenv("RUN")
	out["input_sha256"] = fence32.SHA(string(raw))
	return out, nil
}
func main() {
	v, e := read()
	if e != nil {
		v = record{"schema": schema, "verdict": "INCONCLUSIVE", "cause": "missing or inconsistent scope, projected journal or signature"}
	}
	if json.NewEncoder(os.Stdout).Encode(v) != nil {
		fmt.Fprintln(os.Stderr, "receipt unavailable")
		os.Exit(3)
	}
	if e != nil {
		os.Exit(2)
	}
	if v["verdict"] == "FAIL" {
		os.Exit(1)
	}
}
