#!/usr/bin/env python3
"""Phase 4: scheduler comparison — model/SCHEDULING_MODEL.md's five
schedulers (PeriodicUniform, EventDriven, Hybrid, Adaptive, NaiveRecheckAll)
driven against the REAL, live operator (kind-trustgap), using the same real
revocation mechanism proven in Phase 1/3/5 (a ConfigMap edit the
RevocationCollector actually reads via a real `cosign verify` + registry
call). Every timestamp is real wall-clock time observed via `kubectl get
-o json`; every "external cost" number is read from the operator's own
live Prometheus counter (`trustgap_collector_calls_total`), not computed
from a model.

`phase1-smoke-test`/`phase1-smoke-test-untrusted` were removed for the
duration of this experiment (backed up to
results/phase4_baselines/phase1_smoke_test_backup.yaml) because they also
use a Revocation source under PeriodicUniform with no scheduling override,
which would otherwise silently add to the exact same shared counter this
script measures — a real contamination risk found by inspecting their
spec, not assumed absent.

EventDriven's wait budget is deliberately shorter than the other
strategies': model/SCHEDULING_MODEL.md §3.2 states, in advance of running
this, the structural prediction that EventDriven cannot detect a
ConfigMap-driven revocation at all (no Kubernetes-observable event fires
for it), so a long timeout would only waste wall-clock time confirming an
already-derived certainty, not gather more information.
"""
import json
import subprocess
import sys
import time
import pathlib
import hashlib
from datetime import datetime, timezone

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "scheduling"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"

STRATEGIES = ["PeriodicUniform", "NaiveRecheckAll", "Hybrid", "Adaptive", "EventDriven"]
STALENESS_BUDGET = "5s"  # tau: short so a live experiment is tractable (disclosed, same principle as Phase 5)

POLL_INTERVAL = 0.5


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def run(args, input_text=None, check=True):
    result = subprocess.run(KUBECTL + args, input=input_text, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {result.stderr}")
    return result


def apply_yaml(yaml_text):
    run(["apply", "-f", "-"], input_text=yaml_text)


def delete_ignore(args):
    run(args + ["--ignore-not-found", "--now"], check=False)


def get_json(kind, name, namespace=NAMESPACE):
    result = run(["get", kind, name, "-n", namespace, "-o", "json"], check=False)
    if result.returncode != 0:
        return None
    return json.loads(result.stdout)


def poll_until(predicate, timeout, interval=POLL_INTERVAL, since=None):
    start = time.monotonic()
    reference = since if since is not None else start
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - reference, val
        time.sleep(interval)
    return None, None


def parse_iso(s):
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def wait_proc_split(ata_obj, fault_start_iso):
    """Timepoint decomposition (model/TIMEPOINT_DECOMPOSITION_ASSESSMENT.md): splits
    delta_rec's scheduling-cadence component out as delta_wait
    (t_observed - t_available), using sourceStates[].evidenceTimestamp as
    t_observed (the collector stamps Evidence.Timestamp at its own fetch
    time - operator/internal/collector/revocation.go) and the fault-inject
    instant as t_available (valid for this ConfigMap-backed fault: no real
    external propagation stage, see the assessment doc). Returns None if
    the field is missing rather than guessing.

    delta_proc (t_state - t_observed) was attempted and DROPPED: a smoke
    test found status.lastTransition.timestamp uses the reconcile's own
    *start*-time (`now := time.Now()` at
    operator/internal/controller/artifacttrustassessment_controller.go:130),
    captured before that reconcile's per-source collector fetch runs - so
    it is structurally earlier than evidenceTimestamp for the very source
    that caused the transition, making a naive t_state - t_observed
    negative by construction, not by measurement. Reporting it would be
    exactly the kind of unexamined number this study does not report. Fixing this for real needs a new field written right before
    the status write (or moving the `now` capture), which is an operator
    code change out of scope for this rerun; recorded as a disclosed
    instrumentation gap rather than papered over with a fabricated number.
    """
    status = (ata_obj or {}).get("status", {})
    t_available = parse_iso(fault_start_iso)
    t_observed = None
    for src in status.get("sourceStates", []):
        if src.get("type") == "Revocation":
            t_observed = parse_iso(src.get("evidenceTimestamp"))
            break
    if t_available is None or t_observed is None:
        return None
    return (t_observed - t_available).total_seconds()


def set_revoked_identity(identity, revoked):
    cm = get_json("configmap", "trustgap-revoked-identities")
    data = cm.get("data") or {}
    key = hashlib.sha256(identity.encode()).hexdigest()
    if revoked:
        data[key] = identity + " | phase4-scheduler-experiment"
    else:
        data.pop(key, None)
    cm["data"] = data
    apply_yaml(json.dumps(cm))


def deployment_yaml(name, image, replicas=1):
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  replicas: {replicas}
  selector:
    matchLabels: {{app: {name}}}
  template:
    metadata:
      labels: {{app: {name}}}
    spec:
      containers:
      - name: app
        image: busybox:1.36.1
        command: ["sleep", "3600"]
"""


def ata_yaml(name, strategy, workload_name):
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: {STALENESS_BUDGET}
  schedulingStrategy: {strategy}
  sources:
    - type: Revocation
      degradedCeiling: 3s
      untrustedCeiling: 10s
  enforcementPolicy:
    onRevoked: audit
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


def metrics_text():
    """Reads the operator's live /metrics via a short-lived port-forward.
    A fresh port-forward per read (not held open) avoids leaking
    background processes across trials — the same crash-safety concern
    that applies to every long-running experiment job."""
    pod = run(["-n", "operator-system", "get", "pod", "-l", "control-plane=controller-manager",
               "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", "operator-system", "port-forward", pod, "18099:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        for _ in range(10):
            try:
                out = subprocess.run(["curl", "-s", "http://127.0.0.1:18099/metrics"],
                                      capture_output=True, text=True, timeout=5)
                if out.returncode == 0 and out.stdout:
                    return out.stdout
            except Exception:
                pass
            time.sleep(0.5)
        return ""
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def collector_calls_total(text, strategy, source_type="Revocation"):
    target = f'trustgap_collector_calls_total{{scheduling_strategy="{strategy}",source_type="{source_type}"}}'
    for line in text.splitlines():
        if line.startswith(target):
            return int(float(line.split()[-1]))
    return 0


def run_trial(strategy, rep):
    name = f"p4-sched-{strategy.lower()}-{rep}"
    wl = name + "-wl"
    detect_timeout = 25 if strategy == "EventDriven" else 60
    trial = {"strategy": strategy, "rep": rep, "started_at": now_iso(),
             "staleness_budget_s": STALENESS_BUDGET, "detect_timeout_s": detect_timeout}
    try:
        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=False)
        apply_yaml(deployment_yaml(wl, "busybox:1.36.1"))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])

        apply_yaml(ata_yaml(name, strategy, wl))
        elapsed, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED",
            timeout=30)
        trial["time_to_initial_trusted_s"] = elapsed
        if elapsed is None:
            trial["status"] = "error"
            trial["error"] = "never reached initial TRUSTED"
            return trial

        before_text = metrics_text()
        calls_before = collector_calls_total(before_text, strategy)

        fault_start = time.monotonic()
        fault_start_iso = now_iso()
        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=True)

        def check_revoked():
            obj = get_json("artifacttrustassessment", name)
            if obj and obj.get("status", {}).get("trustState") == "REVOKED":
                return obj
            return None

        elapsed_detect, detected_obj = poll_until(check_revoked, timeout=detect_timeout, since=fault_start)
        trial["delta_rec_s"] = elapsed_detect
        trial["detected"] = elapsed_detect is not None
        if detected_obj is not None:
            trial["delta_wait_s"] = wait_proc_split(detected_obj, fault_start_iso)

        after_text = metrics_text()
        calls_after = collector_calls_total(after_text, strategy)
        trial["external_calls_during_trial"] = calls_after - calls_before

        tau = float(STALENESS_BUDGET.rstrip("s"))
        # Strict compliance: compliant iff
        # measured_age <= tau, full stop. No silent slack (2*tau, 1.5*tau,
        # etc.) is applied here. Any real excess over tau is a separately
        # measured, separately reported quantity (excess_over_tau_s below)
        # - it is never folded back into tau itself.
        if strategy == "EventDriven":
            trial["tau_compliant"] = None  # no periodic component; tau-compliance is not a claim this strategy makes
            trial["excess_over_tau_s"] = None
        elif elapsed_detect is not None:
            trial["tau_compliant"] = elapsed_detect <= tau
            trial["excess_over_tau_s"] = max(0.0, elapsed_detect - tau)
        else:
            trial["tau_compliant"] = False
            trial["excess_over_tau_s"] = None

        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def already_done(out_path):
    done = set()
    if not out_path.exists():
        return done
    for line in out_path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("status") == "ok":
            done.add((rec.get("strategy"), rec.get("rep")))
    return done


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=10)
    parser.add_argument("--strategies", nargs="*", default=STRATEGIES)
    parser.add_argument("--out", type=str, default="scheduler_comparison.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    done = already_done(out_path)
    if done:
        print(f"resuming: {len(done)} (strategy, rep) combinations already completed, will be skipped", file=sys.stderr)

    for strategy in args.strategies:
        for rep in range(args.n):
            if (strategy, rep) in done:
                continue
            print(f"[scheduler] strategy={strategy} rep={rep+1}/{args.n}", file=sys.stderr)
            trial = run_trial(strategy, rep)
            print(f"  -> {trial.get('status')} {json.dumps({k: v for k, v in trial.items() if k not in ('started_at', 'finished_at')})}", file=sys.stderr)
            with out_path.open("a") as f:
                f.write(json.dumps(trial) + "\n")

    print(f"done. results written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
