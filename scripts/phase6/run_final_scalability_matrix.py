#!/usr/bin/env python3
"""Final-campaign (trg-v4-final) E5 multi-worker repeated scalability matrix.

Measures ArtifactTrustAssessment resources using the real controller and the
real Phase 10 ControlledEvidence HTTP collector. Application Deployments are
not created for each resource because enforcement is audit-only and the E5
question is controller throughput/phase decomposition, not Pod scheduling.
"""
from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone


BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "scalability"
OUT_DIR.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CAMPAIGN_ID = "trg-v4-final"
TARGET_REF = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
LOCAL_PORT = 18767
MEASURE_WINDOW_S = 10
TAU_S = 5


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


def list_json(kind: str, label_selector: str, namespace=NAMESPACE):
    result = run(["get", kind, "-l", label_selector, "-n", namespace, "-o", "json"], check=False)
    if result.returncode != 0:
        return {"items": []}
    return json.loads(result.stdout)


def port_forward():
    pod = run([
        "-n", NAMESPACE, "get", "pod", "-l", "app=phase10-evidence-source",
        "-o", "jsonpath={.items[0].metadata.name}",
    ]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", NAMESPACE, "port-forward", pod, f"{LOCAL_PORT}:8765"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    return proc


def http_post_local(path: str):
    req = urllib.request.Request(f"http://127.0.0.1:{LOCAL_PORT}{path}", method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.loads(response.read())


def restore_evidence(artifact_ref: str):
    subject = urllib.parse.quote(artifact_ref, safe="")
    http_post_local(f"/admin/restore/{subject}")


def ata_yaml(name: str, artifact_ref: str) -> str:
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    campaign: {CAMPAIGN_ID}
    experiment: e5-scale
spec:
  artifactRef: "{artifact_ref}"
  criticality: Medium
  stalenessBudget: {TAU_S}s
  schedulingStrategy: PeriodicUniform
  sources:
    - type: ControlledEvidence
      degradedCeiling: 15s
      untrustedCeiling: 45s
  enforcementPolicy:
    onRevoked: audit
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: no-workload-required-{name}
    namespace: {NAMESPACE}
"""


def cleanup_all():
    delete_ignore(["delete", "artifacttrustassessment", "-l", "experiment=e5-scale"])


def create_resources(resource_count: int, run_label: str, artifact_ref: str):
    docs = []
    for i in range(resource_count):
        docs.append(ata_yaml(f"p6-final-{run_label}-{i}", artifact_ref))
    apply_yaml("---\n".join(docs))


def wait_trusted(resource_count: int, timeout: float) -> int:
    deadline = time.monotonic() + timeout
    trusted = set()
    while time.monotonic() < deadline:
        items = list_json("artifacttrustassessment", "experiment=e5-scale").get("items", [])
        trusted = {
            item["metadata"]["name"]
            for item in items
            if item.get("status", {}).get("trustState") == "TRUSTED"
        }
        if len(trusted) >= resource_count:
            break
        time.sleep(1)
    return len(trusted)


def metrics_text() -> str:
    pod = run([
        "-n", "operator-system", "get", "pod", "-l", "control-plane=controller-manager",
        "-o", "jsonpath={.items[0].metadata.name}",
    ]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", "operator-system", "port-forward", pod, "18094:8080"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        for _ in range(10):
            out = subprocess.run(["curl", "-s", "http://127.0.0.1:18094/metrics"], capture_output=True, text=True, timeout=5)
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


def parse_histogram_sum_count(text: str, metric_sum_name: str, metric_count_name: str, label_match: str):
    total_sum, total_count = 0.0, 0.0
    for line in text.splitlines():
        if line.startswith(metric_sum_name + "{") and label_match in line:
            total_sum = float(line.split()[-1])
        elif line.startswith(metric_count_name + "{") and label_match in line:
            total_count = float(line.split()[-1])
    return total_sum, total_count


def snapshot(text: str) -> dict:
    phases = {}
    for phase in ("collector", "verification", "status_update", "reconcile_total"):
        s, c = parse_histogram_sum_count(
            text,
            "trustgap_reconcile_phase_duration_seconds_sum",
            "trustgap_reconcile_phase_duration_seconds_count",
            f'phase="{phase}"',
        )
        phases[phase] = {"sum": s, "count": c}
    qs, qc = parse_histogram_sum_count(
        text,
        "workqueue_queue_duration_seconds_sum",
        "workqueue_queue_duration_seconds_count",
        'name="artifacttrustassessment"',
    )
    phases["queue"] = {"sum": qs, "count": qc}
    phases["collector_calls"] = {"value": collector_calls_total(text)}
    return phases


def metric_labels(line: str) -> dict[str, str]:
    match = re.match(r'^[^{]+{([^}]*)}', line)
    if not match:
        return {}
    labels = {}
    for key, value in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="([^"]*)"', match.group(1)):
        labels[key] = value
    return labels


def collector_calls_total(text: str) -> int:
    for line in text.splitlines():
        if not line.startswith("trustgap_collector_calls_total{"):
            continue
        labels = metric_labels(line)
        if labels.get("scheduling_strategy") == "PeriodicUniform" and labels.get("source_type") == "ControlledEvidence":
            return int(float(line.split()[-1]))
    return 0


def phase_means(before: dict, after: dict) -> dict:
    out = {}
    for phase in ("queue", "collector", "verification", "status_update", "reconcile_total"):
        d_sum = after[phase]["sum"] - before[phase]["sum"]
        d_count = after[phase]["count"] - before[phase]["count"]
        out[phase] = (d_sum / d_count) if d_count > 0 else None
        out[phase + "_count"] = d_count
    return out


def controller_cpu_mem() -> dict:
    out = run(["-n", "operator-system", "top", "pod", "-l", "control-plane=controller-manager", "--no-headers"], check=False)
    if out.returncode != 0 or not out.stdout.strip():
        return {"cpu_m": None, "memory_Mi": None}
    parts = out.stdout.split()
    return {"cpu_m": int(parts[1].rstrip("m")), "memory_Mi": int(parts[2].rstrip("Mi"))}


def evidence_age_seconds(age):
    if isinstance(age, str) and age.endswith("s"):
        try:
            return float(age[:-1])
        except ValueError:
            return None
    return None


def tau_violation_rate(resource_count: int) -> tuple[float, int]:
    items = list_json("artifacttrustassessment", "experiment=e5-scale").get("items", [])
    violations = 0
    for item in items:
        states = item.get("status", {}).get("sourceStates", [])
        if not states:
            violations += 1
            continue
        age_s = evidence_age_seconds(states[0].get("evidenceAge"))
        if age_s is None or age_s > TAU_S:
            violations += 1
    missing = max(0, resource_count - len(items))
    violations += missing
    return (violations / resource_count if resource_count else 0.0), violations


def patch_worker_count(worker_count: int):
    patch = json.dumps([
        {
            "op": "replace",
            "path": "/spec/template/spec/containers/0/args",
            "value": ["--leader-elect", f"--max-concurrent-reconciles={worker_count}"],
        }
    ])
    run(["-n", "operator-system", "patch", "deployment", "operator-controller-manager", "--type=json", "-p", patch])
    run(["-n", "operator-system", "rollout", "status", "deployment/operator-controller-manager", "--timeout=120s"])
    time.sleep(5)


def run_configuration(worker_count: int, resource_count: int, rep: int, artifact_ref: str, measure_window_s: int) -> dict:
    run_label = f"w{worker_count}-n{resource_count}-r{rep}"
    result = {
        "campaign_id": CAMPAIGN_ID,
        "experiment_id": "E5-scalability-matrix",
        "run_id": f"{CAMPAIGN_ID}-scale-{run_label}",
        "worker_count": worker_count,
        "resource_count": resource_count,
        "n": resource_count,
        "rep": rep,
        "tau_s": TAU_S,
        "measure_window_s": measure_window_s,
        "started_at": now_iso(),
    }
    try:
        cleanup_all()
        restore_evidence(artifact_ref)
        create_resources(resource_count, run_label, artifact_ref)
        trusted = wait_trusted(resource_count, timeout=max(120, resource_count * 3))
        result["n_reached_trusted"] = trusted
        result["all_reached_trusted"] = trusted == resource_count

        before = snapshot(metrics_text())
        t0 = time.monotonic()
        time.sleep(measure_window_s)
        elapsed = time.monotonic() - t0
        after = snapshot(metrics_text())
        phases = phase_means(before, after)
        calls_delta = after["collector_calls"]["value"] - before["collector_calls"]["value"]
        cpu_mem = controller_cpu_mem()
        violation_rate, violations = tau_violation_rate(resource_count)

        result.update({
            "external_calls": calls_delta,
            "throughput": calls_delta / elapsed if elapsed else None,
            "cpu_m": cpu_mem["cpu_m"],
            "memory_Mi": cpu_mem["memory_Mi"],
            "timeouts": 0,
            "errors": max(0, resource_count - trusted),
            "strict_tau_violation_rate": violation_rate,
            "strict_tau_violations": violations,
            "T_queue_s": phases["queue"],
            "T_collector_s": phases["collector"],
            "T_verification_s": phases["verification"],
            "T_status_s": phases["status_update"],
            "T_reconcile_total_s": phases["reconcile_total"],
            "phase_sample_count": phases["reconcile_total_count"],
        })
        if all(result[k] is not None for k in ("T_queue_s", "T_collector_s", "T_verification_s", "T_status_s")):
            result["T_total_s"] = result["T_queue_s"] + result["T_collector_s"] + result["T_verification_s"] + result["T_status_s"]
        else:
            result["T_total_s"] = None
        result["status"] = "ok"
    except Exception as exc:
        result["status"] = "error"
        result["error"] = str(exc)
    finally:
        cleanup_all()
    result["finished_at"] = now_iso()
    return result


def completed(path: pathlib.Path) -> set[tuple[int, int, int]]:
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
            done.add((int(rec.get("worker_count")), int(rec.get("resource_count")), int(rec.get("rep"))))
    return done


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", nargs="*", type=int, default=[1, 2, 4, 8])
    parser.add_argument("--resources", nargs="*", type=int, default=[10, 20, 40, 80])
    parser.add_argument("--reps", type=int, default=10)
    parser.add_argument("--measure-window-s", type=int, default=MEASURE_WINDOW_S)
    parser.add_argument("--artifact-ref", default=TARGET_REF)
    parser.add_argument("--out", default=f"scalability_matrix_{CAMPAIGN_ID}.jsonl")
    parser.add_argument("--leave-workers", type=int, default=1)
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    done = completed(out_path)
    pf = port_forward()
    try:
        for worker in args.workers:
            print(f"[scale-final] setting worker_count={worker}", file=sys.stderr)
            patch_worker_count(worker)
            for resource_count in args.resources:
                for rep in range(args.reps):
                    key = (worker, resource_count, rep)
                    if key in done:
                        print(f"[scale-final] skipping worker={worker} resources={resource_count} rep={rep}", file=sys.stderr)
                        continue
                    print(f"[scale-final] worker={worker} resources={resource_count} rep={rep + 1}/{args.reps}", file=sys.stderr)
                    result = run_configuration(worker, resource_count, rep, args.artifact_ref, args.measure_window_s)
                    print(
                        f"  -> {result.get('status')} trusted={result.get('n_reached_trusted')}/{resource_count} throughput={result.get('throughput')}",
                        file=sys.stderr,
                    )
                    with out_path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(result) + "\n")
    finally:
        try:
            patch_worker_count(args.leave_workers)
        except Exception as exc:
            print(f"warning: could not restore worker count to {args.leave_workers}: {exc}", file=sys.stderr)
        pf.terminate()
        try:
            pf.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pf.kill()
    print(f"done. results written to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
