#!/usr/bin/env python3
"""Decomposes real reconcile latency into T_queue + T_collector +
T_verification + T_status, at the same worst-tested configuration the
paper's Scalability section already measures (N=30, tau=5s). This needs
per-phase instrumentation inside the reconcile loop, not just a rerun.

T_queue is read from controller-runtime's own built-in, already-exported
workqueue_queue_duration_seconds histogram (no new instrumentation needed -
it already exists). T_collector/T_verification/T_status_update/
T_reconcile_total come from the new trustgap_reconcile_phase_duration_seconds
HistogramVec added to operator/internal/controller/metrics.go and populated
by Reconcile() itself (artifacttrustassessment_controller.go).

Real, disclosed limitation, stated plainly: these are Prometheus
histograms shared by the whole controller process, not per-trial-scoped -
so this script measures the real, aggregate per-phase mean during a real,
fixed measurement window under real load, the same aggregate-throughput
design Phase 6's own run_configuration() already uses for achieved check
rate (N=30 objects sharing one set of counters, not one counter per
object).
"""
import json
import re
import subprocess
import sys
import time
import pathlib
from datetime import datetime, timezone

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "scalability"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
MEASURE_WINDOW_S = 45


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


def list_json(kind, label_selector, namespace=NAMESPACE):
    result = run(["get", kind, "-l", label_selector, "-n", namespace, "-o", "json"], check=False)
    if result.returncode != 0:
        return {"items": []}
    return json.loads(result.stdout)


def deployment_yaml(name):
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels: {{phasel-run: "true"}}
spec:
  replicas: 1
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


def ata_yaml(name, tau_s, workload_name):
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels: {{phasel-run: "true"}}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: {tau_s}s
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


def cleanup_all():
    delete_ignore(["delete", "artifacttrustassessment", "-l", "phasel-run=true"])
    delete_ignore(["delete", "deployment", "-l", "phasel-run=true"])


def metrics_text():
    pod = run(["-n", "operator-system", "get", "pod", "-l", "control-plane=controller-manager",
               "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", "operator-system", "port-forward", pod, "18097:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        for _ in range(10):
            try:
                out = subprocess.run(["curl", "-s", "http://127.0.0.1:18097/metrics"],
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


def parse_histogram_sum_count(text, metric_sum_name, metric_count_name, label_match):
    """label_match: substring that must appear in the label set, e.g.
    'phase="collector"' or 'name="artifacttrustassessment"'."""
    total_sum, total_count = None, None
    for line in text.splitlines():
        if line.startswith(metric_sum_name + "{") and label_match in line:
            total_sum = float(line.split()[-1])
        elif line.startswith(metric_count_name + "{") and label_match in line:
            total_count = float(line.split()[-1])
    return total_sum, total_count


def snapshot(text):
    phases = {}
    for phase in ("collector", "verification", "status_update", "reconcile_total"):
        s, c = parse_histogram_sum_count(
            text, "trustgap_reconcile_phase_duration_seconds_sum",
            "trustgap_reconcile_phase_duration_seconds_count", f'phase="{phase}"')
        phases[phase] = {"sum": s or 0.0, "count": c or 0.0}
    qs, qc = parse_histogram_sum_count(
        text, "workqueue_queue_duration_seconds_sum",
        "workqueue_queue_duration_seconds_count", 'name="artifacttrustassessment"')
    phases["queue"] = {"sum": qs or 0.0, "count": qc or 0.0}
    return phases


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=30)
    parser.add_argument("--tau-s", type=int, default=5)
    parser.add_argument("--out", type=str, default="phase_decomposition_n30_tau5.json")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    result = {"n": args.n, "tau_s": args.tau_s, "measure_window_s": MEASURE_WINDOW_S, "started_at": now_iso()}
    names = [f"pl-decomp-{i}" for i in range(args.n)]
    try:
        cleanup_all()
        for name in names:
            apply_yaml(deployment_yaml(name + "-wl"))
        for name in names:
            apply_yaml(ata_yaml(name, args.tau_s, name + "-wl"))

        deadline = time.monotonic() + max(60, args.n * 3)
        trusted = set()
        while time.monotonic() < deadline and len(trusted) < args.n:
            items = list_json("artifacttrustassessment", "phasel-run=true").get("items", [])
            trusted = {it["metadata"]["name"] for it in items
                       if it.get("status", {}).get("trustState") == "TRUSTED"}
            if len(trusted) < args.n:
                time.sleep(1)
        result["n_reached_trusted"] = len(trusted)
        result["all_reached_trusted"] = len(trusted) == args.n

        before = snapshot(metrics_text())
        time.sleep(MEASURE_WINDOW_S)
        after = snapshot(metrics_text())

        phases = {}
        for phase in ("queue", "collector", "verification", "status_update", "reconcile_total"):
            d_sum = after[phase]["sum"] - before[phase]["sum"]
            d_count = after[phase]["count"] - before[phase]["count"]
            phases[phase] = {
                "delta_sum_s": d_sum,
                "delta_count": d_count,
                "mean_s": (d_sum / d_count) if d_count > 0 else None,
            }
        result["phases"] = phases
        result["status"] = "ok"
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)
    finally:
        cleanup_all()
    result["finished_at"] = now_iso()

    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
    print(f"done. results written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
