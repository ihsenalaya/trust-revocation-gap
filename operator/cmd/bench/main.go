// Command bench drives the Phase 3 fault-injection bench: `bench record
// <ID>` runs a scenario (live, against real artifacts/cluster state where
// declared) and saves a trace; `bench replay <path>` loads a saved trace
// and recomputes verdicts with zero network dependency, checking they
// still match what was recorded.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/ihsenalaya/trust-revocation-gap/operator/internal/bench"
)

const (
	kubeContext                = "kind-trustgap"
	revocationNamespace        = "default"
	revocationConfigMap        = "trustgap-revoked-identities"
	allowedBuildersConfigMap   = "trustgap-allowed-builders"
	forbiddenPackagesConfigMap = "trustgap-forbidden-packages"
)

func httpClientForBench() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

func tracesDir() string {
	// Invoked as `go run ./cmd/bench ...` from the operator/ directory
	// (documented in RUNBOOK.md) — repo root is one level up from there.
	return filepath.Join("..", "bench", "traces")
}

func saveAndReport(s bench.Scenario, notes string) error {
	trace := bench.Record(s, time.Now(), notes)
	path := filepath.Join(tracesDir(), s.ID+".json")
	if err := bench.SaveTrace(trace, path); err != nil {
		return err
	}
	fmt.Printf("recorded %s -> %s (%d steps)\n", s.ID, path, len(trace.RecordedVerdicts))
	for i, v := range trace.RecordedVerdicts {
		label := "?"
		if i < len(s.Steps) {
			label = s.Steps[i].Label
		}
		fmt.Printf("  [%d] %-70s composite=%-10s binding=%-14s age=%-10s action=%s\n", i, label, v.Composite, v.BindingSource, v.BindingAge, v.Action)
	}
	return nil
}

func execRekorCheckInPod(namespace, pod string) func() (bool, string) {
	return func() (bool, string) {
		out, err := exec.Command("kubectl", "--context", kubeContext, "exec", "-n", namespace, pod, "--",
			"wget", "-T", "15", "-qO-", "https://rekor.sigstore.dev/api/v1/log").CombinedOutput()
		if err != nil {
			return false, string(out) + " | " + err.Error()
		}
		return true, string(out)
	}
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: bench record <scenarioID> | bench replay <traceFile>")
		os.Exit(2)
	}
	cmd, arg := os.Args[1], os.Args[2]
	ctx := context.Background()

	switch cmd {
	case "replay":
		trace, err := bench.LoadTrace(arg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load trace:", err)
			os.Exit(1)
		}
		result := bench.Replay(trace)
		if result.Matches {
			fmt.Printf("REPLAY OK: %s (%d steps) — offline recomputation matches the recorded trace exactly.\n", result.ScenarioID, result.StepCount)
		} else {
			fmt.Printf("REPLAY MISMATCH: %s\n", result.ScenarioID)
			for _, m := range result.Mismatches {
				fmt.Println(" -", m)
			}
			os.Exit(1)
		}
		return

	case "record":
		var err error
		switch arg {
		case "F01":
			s, e := scenarioF01(ctx)
			err = e
			if e == nil {
				err = saveAndReport(s, "control: unsigned artifact")
			}
		case "F02":
			s, e := scenarioF02(ctx)
			if e == nil {
				err = saveAndReport(s, "control: unauthorized signer")
			} else {
				err = e
			}
		case "F03":
			s, e := scenarioF03(ctx)
			if e == nil {
				err = saveAndReport(s, "control: modified artifact")
			} else {
				err = e
			}
		case "F04":
			s, e := scenarioF04(ctx)
			if e == nil {
				err = saveAndReport(s, "control: no transparency proof")
			} else {
				err = e
			}
		case "F05_F06":
			cl, e := newClusterClient(kubeContext)
			if e != nil {
				err = e
				break
			}
			s, e := scenarioF05F06(ctx, cl, revocationNamespace, revocationConfigMap)
			if e == nil {
				err = saveAndReport(s, "core: signer/workflow identity revoked live")
			} else {
				err = e
			}
		case "F07":
			cl, e := newClusterClient(kubeContext)
			if e != nil {
				err = e
				break
			}
			s, e := scenarioF07(ctx, cl, revocationNamespace, allowedBuildersConfigMap)
			if e == nil {
				err = saveAndReport(s, "core: builder removed from allow-list live")
			} else {
				err = e
			}
		case "F10":
			cl, e := newClusterClient(kubeContext)
			if e != nil {
				err = e
				break
			}
			s, e := scenarioF10(ctx, cl, revocationNamespace, forbiddenPackagesConfigMap)
			if e == nil {
				err = saveAndReport(s, "core: new forbidden dependency added to policy live")
			} else {
				err = e
			}
		case "F08":
			s, e := scenarioF08(ctx)
			if e == nil {
				err = saveAndReport(s, "core: identity/provenance policy tightened after deployment")
			} else {
				err = e
			}
		case "F09":
			s, e := scenarioF09(ctx)
			if e == nil {
				err = saveAndReport(s, "core: real critical CVE reflected")
			} else {
				err = e
			}
		case "F11":
			s, e := scenarioF11(ctx)
			if e == nil {
				err = saveAndReport(s, "core: SBOM staleness")
			} else {
				err = e
			}
		case "F12":
			s, e := scenarioF12(ctx)
			if e == nil {
				err = saveAndReport(s, "core: vulnerability attestation staleness")
			} else {
				err = e
			}
		case "F13":
			s, e := scenarioF13(ctx)
			if e == nil {
				err = saveAndReport(s, "core: provenance staleness")
			} else {
				err = e
			}
		case "F14":
			s, e := scenarioF14(ctx)
			if e == nil {
				err = saveAndReport(s, "core: enforcement policy changed after deployment")
			} else {
				err = e
			}
		case "F15":
			cl, e := newClusterClient(kubeContext)
			if e != nil {
				err = e
				break
			}
			s, e := scenarioF15(ctx, cl, revocationNamespace)
			if e == nil {
				err = saveAndReport(s, "core: evidence source unavailable")
			} else {
				err = e
			}
		case "F16":
			s, e := scenarioF16(ctx)
			if e == nil {
				err = saveAndReport(s, "adversary A3: frozen source (disclosed simulation)")
			} else {
				err = e
			}
		case "F17":
			cl, e := newClusterClient(kubeContext)
			if e != nil {
				err = e
				break
			}
			s, e := scenarioF17(ctx, cl, revocationNamespace, execRekorCheckInPod("default", "netpol-f17-test"))
			if e == nil {
				err = saveAndReport(s, "adversary A3: real network partition")
			} else {
				err = e
			}
		case "F18":
			s := scenarioF18(6 * time.Hour)
			err = saveAndReport(s, "adversary A3: replay of a stale proof (disclosed presentation simulation)")
		case "F19":
			s, e := scenarioF19(ctx, 5*time.Second)
			if e == nil {
				err = saveAndReport(s, "adversary A3: controlled injected delay")
			} else {
				err = e
			}
		default:
			fmt.Fprintf(os.Stderr, "unknown scenario %q\n", arg)
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "record failed:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", cmd)
		os.Exit(2)
	}
}
