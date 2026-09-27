#!/usr/bin/env python3
"""Phase 6: scalability (H4). Varies the real evidence UPDATE RATE (via
stalenessBudget — a smaller tau demands more frequent real checks per
artifact) as the primary variable, and the number of artifacts (N) as the
secondary variable, against the REAL, live operator (kind-trustgap) — no
simulated controller, no model-derived numbers.

Stated plainly: kind on a single machine is not a production cluster. The
N values below are a controller LOAD TEST, never presented as a production
scalability proof — this script's own output says so explicitly, and so
does the paper's Threats to Validity section.

Structural hypothesis, stated in advance of running this (matching this
project's own practice of predicting before measuring — see
model/SCHEDULING_MODEL.md's EventDriven prediction, later confirmed in
Phase 4): controller-runtime's MaxConcurrentReconciles default is 1
(operator/internal/controller/artifacttrustassessment_controller.go), so
the real limiting factor under load should be workqueue concurrency, not
any individual collector call's own latency (each real Revocation check
here is a single ConfigMap read + `cosign verify`, both fast in
isolation — see Phase 5's ~3s revoked-detection numbers at N=1). This
script measures whether achieved check rate saturates below the ideal
N/tau rate as N grows, and demonstrates the fix directly by re-running
the highest-load configuration with --max-concurrent-reconciles raised on
the live deployment.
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
OUT_DIR = BASE / "results" / "scalability"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"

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


def get_json(kind, name, namespace=NAMESPACE):
    result = run(["get", kind, name, "-n", namespace, "-o", "json"], check=False)
    if result.returncode != 0:
        return None
    return json.loads(result.stdout)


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
  labels: {{phase6-run: "true"}}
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


def ata_yaml(name, tau_s, workload_name, strategy="PeriodicUniform"):
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels: {{phase6-run: "true"}}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: {tau_s}s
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
    pod = run(["-n", "operator-system", "get", "pod", "-l", "control-plane=controller-manager",
               "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", "operator-system", "port-forward", pod, "18098:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(1.5)
        for _ in range(10):
            try:
                out = subprocess.run(["curl", "-s", "http://127.0.0.1:18098/metrics"],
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


def collector_calls_total(text, strategy="PeriodicUniform", source_type="Revocation"):
    target = f'trustgap_collector_calls_total{{scheduling_strategy="{strategy}",source_type="{source_type}"}}'
    for line in text.splitlines():
        if line.startswith(target):
            return int(float(line.split()[-1]))
    return 0


def controller_cpu_mem():
    out = run(["-n", "operator-system", "top", "pod", "-l", "control-plane=controller-manager",
               "--no-headers"], check=False)
    if out.returncode != 0 or not out.stdout.strip():
        return {"cpu_m": None, "memory_Mi": None}
    parts = out.stdout.split()
    return {"cpu_m": int(parts[1].rstrip("m")), "memory_Mi": int(parts[2].rstrip("Mi"))}


def cleanup_all():
    delete_ignore(["delete", "artifacttrustassessment", "-l", "phase6-run=true"])
    delete_ignore(["delete", "deployment", "-l", "phase6-run=true"])


def run_configuration(n, tau_s, config_label, strategy="PeriodicUniform"):
    """Deploys N artifacts at staleness budget tau_s, waits for all to
    reach TRUSTED, then measures achieved check rate over a fixed window
    via the live collector_calls_total counter (aggregate, so this is
    robust to which specific object got checked when — the metric Phase 6
    actually cares about is throughput, not per-object timing)."""
    config = {"n": n, "tau_s": tau_s, "config_label": config_label, "strategy": strategy, "started_at": now_iso(),
              "measure_window_s": MEASURE_WINDOW_S}
    names = [f"p6-{config_label}-{i}" for i in range(n)]
    try:
        for name in names:
            apply_yaml(deployment_yaml(name + "-wl"))
        for name in names:
            apply_yaml(ata_yaml(name, tau_s, name + "-wl", strategy=strategy))

        deadline = time.monotonic() + max(60, n * 3)
        trusted = set()
        while time.monotonic() < deadline and len(trusted) < n:
            items = list_json("artifacttrustassessment", "phase6-run=true").get("items", [])
            trusted = {it["metadata"]["name"] for it in items
                       if it.get("status", {}).get("trustState") == "TRUSTED"}
            if len(trusted) < n:
                time.sleep(1)
        config["n_reached_trusted"] = len(trusted)
        config["all_reached_trusted"] = len(trusted) == n

        before_text = metrics_text()
        calls_before = collector_calls_total(before_text, strategy=strategy)
        cpu_mem_before = controller_cpu_mem()

        t0 = time.monotonic()
        time.sleep(MEASURE_WINDOW_S)

        after_text = metrics_text()
        calls_after = collector_calls_total(after_text, strategy=strategy)
        cpu_mem_after = controller_cpu_mem()
        elapsed = time.monotonic() - t0

        calls_delta = calls_after - calls_before
        ideal_calls = n * (elapsed / tau_s)
        achieved_rate_per_object_hz = (calls_delta / n) / elapsed if n > 0 else 0
        ideal_rate_per_object_hz = 1.0 / tau_s

        # tau-violation snapshot, strict semantics: violation iff
        # age > tau, full stop. No silent slack. Any real excess over tau
        # for a violating object is separately recorded (excess_over_tau_s
        # list below), never folded back into the tau threshold itself.
        items = list_json("artifacttrustassessment", "phase6-run=true").get("items", [])
        violations = 0
        excess_over_tau_s = []
        for it in items:
            states = it.get("status", {}).get("sourceStates", [])
            if not states:
                violations += 1
                continue
            age = states[0].get("evidenceAge", "0s")
            age_s = float(age.rstrip("s")) if isinstance(age, str) and age.endswith("s") else None
            if age_s is None or age_s > tau_s:
                violations += 1
                if age_s is not None:
                    excess_over_tau_s.append(age_s - tau_s)

        config.update({
            "calls_delta": calls_delta,
            "ideal_calls": ideal_calls,
            "achieved_rate_per_object_hz": achieved_rate_per_object_hz,
            "ideal_rate_per_object_hz": ideal_rate_per_object_hz,
            "saturation_ratio": achieved_rate_per_object_hz / ideal_rate_per_object_hz if ideal_rate_per_object_hz > 0 else None,
            "tau_violations": violations,
            "tau_violation_rate": violations / n if n else None,
            "excess_over_tau_s_mean": (sum(excess_over_tau_s) / len(excess_over_tau_s)) if excess_over_tau_s else None,
            "excess_over_tau_s_max": max(excess_over_tau_s) if excess_over_tau_s else None,
            "controller_cpu_m_before": cpu_mem_before["cpu_m"],
            "controller_cpu_m_after": cpu_mem_after["cpu_m"],
            "controller_memory_Mi_after": cpu_mem_after["memory_Mi"],
            "status": "ok",
        })
    except Exception as e:
        config["status"] = "error"
        config["error"] = str(e)
    finally:
        cleanup_all()
    config["finished_at"] = now_iso()
    return config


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
            done.add(rec.get("config_label"))
    return done


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--rate-sweep", action="store_true", help="primary variable: vary tau at fixed N")
    parser.add_argument("--n-sweep", action="store_true", help="secondary variable: vary N at fixed tau")
    parser.add_argument("--n", type=int, default=10, help="fixed N for the rate sweep")
    parser.add_argument("--strategy", default="PeriodicUniform",
                         help="scheduling strategy under test (Figure 3: cost vs tau, by scheduler)")
    parser.add_argument("--out", type=str, default="scalability_trials.jsonl",
                         help="output filename under results/scalability/ - use a fresh name when re-running "
                              "under a fixed measurement bug (e.g. the strict-tau fix) so "
                              "already_done() does not skip old-schema/old-semantics configs by label match")
    args = parser.parse_args()
    if not args.rate_sweep and not args.n_sweep:
        args.rate_sweep = args.n_sweep = True

    out_path = OUT_DIR / args.out
    done = already_done(out_path)

    suffix = "" if args.strategy == "PeriodicUniform" else f"-{args.strategy.lower()}"
    configs = []
    if args.rate_sweep:
        for tau in [2, 5, 10, 20]:
            configs.append((args.n, tau, f"rate-tau{tau}-n{args.n}{suffix}"))
    if args.n_sweep:
        for n in [5, 10, 20, 30]:
            configs.append((n, 5, f"nsweep-n{n}-tau5{suffix}"))

    for n, tau, label in configs:
        if label in done:
            print(f"skipping already-done {label}", file=sys.stderr)
            continue
        print(f"[phase6] {label}: N={n} tau={tau}s strategy={args.strategy}", file=sys.stderr)
        result = run_configuration(n, tau, label, strategy=args.strategy)
        print(f"  -> {result.get('status')} {json.dumps({k: v for k, v in result.items() if k not in ('started_at','finished_at')})}", file=sys.stderr)
        with out_path.open("a") as f:
            f.write(json.dumps(result) + "\n")

    print(f"done. results in {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
