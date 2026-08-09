package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Trace is what gets written to bench/traces/*.json: the Scenario that was
// (at least partly) recorded live, the verdicts computed at record time,
// and metadata about when/how recording happened. Replaying a Trace means:
// re-run Scenario through Run with the same StartTime, and check the
// result equals RecordedVerdicts exactly — with zero network calls, since
// Scenario carries only already-captured Evidence values.
type Trace struct {
	Scenario         Scenario  `json:"scenario"`
	StartTime        time.Time `json:"startTime"`
	RecordedAt       time.Time `json:"recordedAt"`
	RecordedVerdicts []Verdict `json:"recordedVerdicts"`
	Notes            string    `json:"notes,omitempty"`
}

func Record(s Scenario, start time.Time, notes string) Trace {
	// start.Round(0) strips time.Time's monotonic reading (documented Go
	// behavior: Round with a zero duration is the idiomatic way to do
	// this). Without it, Run(s, start) computed here uses the monotonic
	// clock for Sub() (when both operands carry a monotonic reading),
	// while a later Replay — after this Trace has round-tripped through
	// JSON, which always drops the monotonic reading — recomputes the same
	// subtraction using the wall clock instead. Those two clock sources
	// agree to within tens of nanoseconds, not exactly, which was enough
	// to make BindingAge differ between record and replay for scenarios
	// evaluated at age ~0. Stripping it here makes record-time computation
	// use the same wall-clock-only arithmetic replay is forced to use, so
	// the two are identical rather than merely close.
	start = start.Round(0)
	return Trace{
		Scenario:         s,
		StartTime:        start,
		RecordedAt:       time.Now(),
		RecordedVerdicts: Run(s, start),
		Notes:            notes,
	}
}

func SaveTrace(t Trace, path string) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

func LoadTrace(path string) (Trace, error) {
	var t Trace
	b, err := os.ReadFile(path)
	if err != nil {
		return t, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, err
	}
	return t, nil
}

// ReplayResult is the outcome of checking a Trace's recorded verdicts
// against a fresh, offline recomputation.
type ReplayResult struct {
	ScenarioID string
	StepCount  int
	Matches    bool
	Mismatches []string
}

// Replay recomputes verdicts from t.Scenario/t.StartTime with no network
// dependency (Run touches nothing but its arguments) and compares them,
// step by step, against t.RecordedVerdicts.
func Replay(t Trace) ReplayResult {
	fresh := Run(t.Scenario, t.StartTime)
	res := ReplayResult{ScenarioID: t.Scenario.ID, StepCount: len(fresh), Matches: true}

	if len(fresh) != len(t.RecordedVerdicts) {
		res.Matches = false
		res.Mismatches = append(res.Mismatches, fmt.Sprintf("step count mismatch: recorded %d, replayed %d", len(t.RecordedVerdicts), len(fresh)))
		return res
	}
	for i := range fresh {
		if fresh[i] != t.RecordedVerdicts[i] {
			res.Matches = false
			label := "?"
			if i < len(t.Scenario.Steps) {
				label = t.Scenario.Steps[i].Label
			}
			res.Mismatches = append(res.Mismatches, fmt.Sprintf(
				"step %d (%s): recorded=%+v replayed=%+v", i, label, t.RecordedVerdicts[i], fresh[i],
			))
		}
	}
	return res
}
