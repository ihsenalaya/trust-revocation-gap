#!/usr/bin/env python3
"""Final-campaign (trg-v4-final) E4 matched-budget scheduler experiment.

For each target budget, the script first calibrates steady-state external
query rate for PeriodicUniform and Adaptive in a fixed no-fault window. It
then runs N detection trials per scheduler/budget condition and records the
calibrated actual calls/minute, detection latency, strict tau compliance,
CPU, memory, errors, and timeouts.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone


BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "scheduling"
OUT_DIR.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CAMPAIGN_ID = "trg-v4-final"
CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
CALIBRATION_WINDOW_S = 180
POLL_INTERVAL_S = 0.5
MATCH_TOLERANCE_PCT = 10.0


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run(args, input_text=None, check=True, timeout=None):
    result = subprocess.run(KUBECTL + args, input=input_text, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {result.stderr}")
    return result


def apply_yaml(yaml_text: str):
    run(["apply", "-f", "-"], input_text=yaml_text)


def delete_ignore(args):
    run(args + ["--ignore-not-found", "--now"], check=False)


def get_json(kind: str, name: str, namespace=NAMESPACE):
    result = run(["get", kind, name, "-n", namespace, "-o", "json"], check=False)
    if result.returncode != 0:
        return None
    return json.loads(result.stdout)


def set_revoked_identity(revoked: bool):
    cm = get_json("configmap", "trustgap-revoked-identities") or {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "trustgap-revoked-identities", "namespace": NAMESPACE},
    }
    data = cm.get("data") or {}
    key = hashlib.sha256(CHAINGUARD_IDENTITY.encode()).hexdigest()
    if revoked:
        data[key] = CHAINGUARD_IDENTITY + " | trg-v4-final-matched-budget"
    else:
        data.pop(key, None)
    cm["data"] = data
    apply_yaml(json.dumps(cm))


def duration_for_budget(budget_calls_per_min: float) -> str:
    seconds = 60.0 / budget_calls_per_min
    if abs(seconds - round(seconds)) < 1e-9:
        return f"{int(round(seconds))}s"
    return f"{int(round(seconds * 1000))}ms"


def adaptive_degraded_for_interval(interval_s: float) -> str:
    # Criticality Medium divides degradedCeiling by 1.5.
    return f"{int(round(interval_s * 1.5 * 1000))}ms"


def deployment_yaml(name: str) -> str:
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    app: {name}
    campaign: {CAMPAIGN_ID}
    experiment: e4-matched-budget
spec:
  replicas: 1
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
        campaign: {CAMPAIGN_ID}
        experiment: e4-matched-budget
    spec:
      containers:
      - name: app
        image: busybox:1.36.1
        command: ["sleep", "3600"]
"""


def ata_yaml(name: str, workload_name: str, strategy: str, target_budget: float) -> str:
    interval = 60.0 / target_budget
    tau = duration_for_budget(target_budget)
    degraded = adaptive_degraded_for_interval(interval) if strategy == "Adaptive" else f"{max(30, int(interval * 3))}s"
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    campaign: {CAMPAIGN_ID}
    experiment: e4-matched-budget
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: {tau}
  schedulingStrategy: {strategy}
  sources:
    - type: Revocation
      degradedCeiling: {degraded}
      untrustedCeiling: 120s
  enforcementPolicy:
    onRevoked: audit
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


def metrics_text() -> str:
    pod = run([
        "-n", "operator-system", "get", "pod", "-l", "control-plane=controller-manager",
        "-o", "jsonpath={.items[0].metadata.name}",
    ]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", "operator-system", "port-forward", pod, "18095:8080"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        for _ in range(10):
            out = subprocess.run(["curl", "-s", "http://127.0.0.1:18095/metrics"], capture_output=True, text=True, timeout=5)
            if out.returncode == 0 and out.stdout:
                return out.stdout
            time.sleep(0.5)
        return ""
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def metric_labels(line: str) -> dict[str, str]:
    match = re.match(r'^[^{]+{([^}]*)}', line)
    if not match:
        return {}
    labels = {}
    for key, value in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"', match.group(1)):
        labels[key] = value
    return labels


def collector_calls_total(text: str, strategy: str, source_type="Revocation") -> int:
    for line in text.splitlines():
        if not line.startswith("trustgap_collector_calls_total{"):
            continue
        labels = metric_labels(line)
        if labels.get("scheduling_strategy") == strategy and labels.get("source_type") == source_type:
            return int(float(line.split()[-1]))
    return 0


def controller_cpu_mem() -> dict:
    out = run(["-n", "operator-system", "top", "pod", "-l", "control-plane=controller-manager", "--no-headers"], check=False)
    if out.returncode != 0 or not out.stdout.strip():
        return {"cpu_m": None, "memory_Mi": None}
    parts = out.stdout.split()
    return {"cpu_m": int(parts[1].rstrip("m")), "memory_Mi": int(parts[2].rstrip("Mi"))}


def poll_until(predicate, timeout: float, interval=POLL_INTERVAL_S, since=None):
    start = time.monotonic()
    reference = since if since is not None else start
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - reference, now_iso(), val
        time.sleep(interval)
    return None, None, None


def cleanup_prefix(prefix: str):
    delete_ignore(["delete", "artifacttrustassessment", "-l", "experiment=e4-matched-budget"])
    delete_ignore(["delete", "deployment", "-l", "experiment=e4-matched-budget"])


def calibrate(strategy: str, target_budget: float, calibration_window_s: int) -> dict:
    name = f"p4-final-cal-{strategy.lower()}-{str(target_budget).replace('.', '-')}"
    workload = name + "-wl"
    set_revoked_identity(False)
    apply_yaml(deployment_yaml(workload))
    run(["wait", "--for=condition=Available", f"deployment/{workload}", "-n", NAMESPACE, "--timeout=60s"])
    apply_yaml(ata_yaml(name, workload, strategy, target_budget))
    poll_until(
        lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED",
        timeout=60,
    )
    before = collector_calls_total(metrics_text(), strategy)
    started = now_iso()
    time.sleep(calibration_window_s)
    after = collector_calls_total(metrics_text(), strategy)
    calls = after - before
    cleanup_prefix("p4-final-cal")
    return {
        "strategy": strategy,
        "target_budget_calls_per_min": target_budget,
        "calibration_started_at": started,
        "calibration_window_s": calibration_window_s,
        "calibration_calls": calls,
        "actual_calls_per_min": calls * 60.0 / calibration_window_s,
    }


def run_trial(strategy: str, target_budget: float, actual_calls_per_min: float, mismatch_pct: float, rep: int) -> dict:
    name = f"p4-final-{strategy.lower()}-b{str(target_budget).replace('.', '-')}-{rep}"
    workload = name + "-wl"
    interval = 60.0 / target_budget
    trial = {
        "campaign_id": CAMPAIGN_ID,
        "experiment_id": "E4-matched-budget-scheduler",
        "run_id": f"{CAMPAIGN_ID}-sched-{strategy}-b{target_budget}-{rep}",
        "scheduler": strategy,
        "strategy": strategy,
        "target_budget_calls_per_min": target_budget,
        "actual_calls_per_min": actual_calls_per_min,
        "actual_query_rate_mismatch_pct": mismatch_pct,
        "allowed_query_rate_mismatch_pct": MATCH_TOLERANCE_PCT,
        "tau_s": interval,
        "rep": rep,
        "headline": True,
        "started_at": now_iso(),
    }
    try:
        set_revoked_identity(False)
        apply_yaml(deployment_yaml(workload))
        run(["wait", "--for=condition=Available", f"deployment/{workload}", "-n", NAMESPACE, "--timeout=60s"])
        apply_yaml(ata_yaml(name, workload, strategy, target_budget))
        elapsed, _, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED",
            timeout=60,
        )
        trial["time_to_initial_trusted_s"] = elapsed
        if elapsed is None:
            raise RuntimeError("never reached initial TRUSTED")

        before_text = metrics_text()
        calls_before = collector_calls_total(before_text, strategy)
        t0 = time.monotonic()
        trial["t0"] = now_iso()
        set_revoked_identity(True)
        detect_timeout = max(60.0, interval * 4)
        detected_s, detected_at, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=detect_timeout,
            since=t0,
        )
        after_text = metrics_text()
        calls_after = collector_calls_total(after_text, strategy)
        trial["detection_latency_s"] = detected_s
        trial["delta_rec_s"] = detected_s
        trial["t_detected"] = detected_at
        trial["detected"] = detected_s is not None
        trial["external_calls_during_detection"] = calls_after - calls_before
        trial["strict_tau_compliant"] = bool(detected_s is not None and detected_s <= interval)
        trial["cpu_m"] = controller_cpu_mem()["cpu_m"]
        trial["memory_Mi"] = controller_cpu_mem()["memory_Mi"]
        trial["errors"] = 0
        trial["timeouts"] = 0 if detected_s is not None else 1
        if detected_s is None:
            raise RuntimeError("detection timeout")
        trial["status"] = "ok"
    except Exception as exc:
        trial["status"] = "error"
        trial["error"] = str(exc)
        trial.setdefault("errors", 1)
    finally:
        set_revoked_identity(False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", workload])
    trial["finished_at"] = now_iso()
    return trial


def completed(path: pathlib.Path) -> set[tuple[str, str, int]]:
    done = set()
    if not path.exists():
        return done
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("campaign_id") == CAMPAIGN_ID and rec.get("status") == "ok":
            done.add((rec.get("strategy"), str(rec.get("target_budget_calls_per_min")), int(rec.get("rep"))))
    return done


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=30)
    parser.add_argument("--budgets", nargs="*", type=float, default=[6.0, 12.0])
    parser.add_argument("--strategies", nargs="*", default=["PeriodicUniform", "Adaptive"])
    parser.add_argument("--calibration-window-s", type=int, default=CALIBRATION_WINDOW_S)
    parser.add_argument("--out", default=f"matched_budget_scheduler_{CAMPAIGN_ID}.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    done = completed(out_path)
    for budget in args.budgets:
        print(f"[matched-budget] calibrating budget={budget} calls/min", file=sys.stderr)
        calibrations = {strategy: calibrate(strategy, budget, args.calibration_window_s) for strategy in args.strategies}
        rates = [c["actual_calls_per_min"] for c in calibrations.values()]
        mean_rate = statistics.mean(rates)
        mismatch_pct = ((max(rates) - min(rates)) / mean_rate * 100.0) if mean_rate else 0.0
        print(f"  calibration rates={rates}, mismatch={mismatch_pct:.2f}%", file=sys.stderr)
        for strategy in args.strategies:
            for rep in range(args.n):
                key = (strategy, str(budget), rep)
                if key in done:
                    print(f"[matched-budget] skipping {strategy} budget={budget} rep={rep}", file=sys.stderr)
                    continue
                print(f"[matched-budget] strategy={strategy} budget={budget} rep={rep + 1}/{args.n}", file=sys.stderr)
                trial = run_trial(strategy, budget, calibrations[strategy]["actual_calls_per_min"], mismatch_pct, rep)
                trial["calibration"] = calibrations[strategy]
                print(f"  -> {trial.get('status')} latency={trial.get('detection_latency_s')} calls/min={trial.get('actual_calls_per_min'):.2f}", file=sys.stderr)
                with out_path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(trial) + "\n")
    print(f"done. results written to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
