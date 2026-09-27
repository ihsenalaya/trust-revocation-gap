#!/usr/bin/env python3
"""Final-campaign (trg-v4-final) E3 quarantine experiment with stable network-block criterion.

The trial is valid only after a positive control of five consecutive
successful HTTP probes, followed by five consecutive failed probes after
quarantine. t_effective is t_stable_block, not NetworkPolicy creation time
and not the first failed probe.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import time
from datetime import datetime, timezone


BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "enforcement"
OUT_DIR.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CAMPAIGN_ID = "trg-v4-final"
CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
PROBER_POD = "p5-final-stable-netprober"
PROBE_PORT = 8080
PROBE_INTERVAL_S = 0.2
REQUIRED_STREAK = 5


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


def listening_deployment_yaml(name: str, replicas=2) -> str:
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    app: {name}
    campaign: {CAMPAIGN_ID}
spec:
  replicas: {replicas}
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
        campaign: {CAMPAIGN_ID}
    spec:
      containers:
      - name: app
        image: busybox:1.36.1
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && httpd -f -p {PROBE_PORT} -h /www"]
        ports:
        - containerPort: {PROBE_PORT}
"""


def ata_yaml(name: str, workload_name: str) -> str:
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    campaign: {CAMPAIGN_ID}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: 3s
  sources:
    - type: Revocation
      degradedCeiling: 5s
      untrustedCeiling: 15s
  enforcementPolicy:
    onRevoked: quarantine
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


def set_revoked_identity(revoked: bool):
    cm = get_json("configmap", "trustgap-revoked-identities") or {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "trustgap-revoked-identities", "namespace": NAMESPACE},
    }
    data = cm.get("data") or {}
    key = hashlib.sha256(CHAINGUARD_IDENTITY.encode()).hexdigest()
    if revoked:
        data[key] = CHAINGUARD_IDENTITY + " | trg-v4-final-quarantine"
    else:
        data.pop(key, None)
    cm["data"] = data
    apply_yaml(json.dumps(cm))


def ensure_prober_pod():
    existing = get_json("pod", PROBER_POD)
    if existing and existing.get("status", {}).get("phase") == "Running":
        return
    delete_ignore(["delete", "pod", PROBER_POD])
    apply_yaml(f"""
apiVersion: v1
kind: Pod
metadata:
  name: {PROBER_POD}
  namespace: {NAMESPACE}
  labels:
    campaign: {CAMPAIGN_ID}
spec:
  containers:
  - name: prober
    image: curlimages/curl:8.11.0
    command: ["sleep", "infinity"]
""")
    run(["wait", "--for=condition=Ready", f"pod/{PROBER_POD}", "-n", NAMESPACE, "--timeout=60s"])


def pod_ips(workload_name: str) -> list[str]:
    result = run(["get", "pod", "-l", f"app={workload_name}", "-n", NAMESPACE, "-o", "json"], check=False)
    if result.returncode != 0:
        return []
    pods = json.loads(result.stdout).get("items", [])
    return [p.get("status", {}).get("podIP") for p in pods if p.get("status", {}).get("podIP")]


def probe_connectivity(target_ip: str, timeout_s=2.0) -> bool:
    ensure_prober_pod()
    try:
        result = subprocess.run(
            KUBECTL + [
                "-n", NAMESPACE, "exec", PROBER_POD, "--",
                "curl", "-s", "-m", str(timeout_s), "-o", "/dev/null", "-w", "%{http_code}",
                f"http://{target_ip}:{PROBE_PORT}/",
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s + 8,
        )
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0 and "200" in result.stdout


def poll_until(predicate, timeout: float, interval=0.5):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - start, now_iso(), val
        time.sleep(interval)
    return None, None, None


def consecutive_probe_streak(target_ip: str, want_success: bool, timeout: float) -> tuple[int, str | None, str | None, list[dict]]:
    deadline = time.monotonic() + timeout
    streak = 0
    first_in_streak = None
    last_ts = None
    samples = []
    while time.monotonic() < deadline:
        started = now_iso()
        ok = probe_connectivity(target_ip)
        sample = {"timestamp": started, "success": ok}
        samples.append(sample)
        if ok == want_success:
            streak += 1
            if streak == 1:
                first_in_streak = started
            last_ts = now_iso()
            if streak >= REQUIRED_STREAK:
                return streak, first_in_streak, last_ts, samples
        else:
            streak = 0
            first_in_streak = None
            last_ts = None
        time.sleep(PROBE_INTERVAL_S)
    return streak, first_in_streak, last_ts, samples


def run_trial(rep: int) -> dict:
    name = f"p5-final-quarantine-{rep}"
    workload = name + "-wl"
    trial = {
        "campaign_id": CAMPAIGN_ID,
        "experiment_id": "E3-stable-quarantine",
        "run_id": f"{CAMPAIGN_ID}-quarantine-{rep}",
        "strategy": "quarantine",
        "rep": rep,
        "probe_interval_s": PROBE_INTERVAL_S,
        "required_consecutive_successes_before": REQUIRED_STREAK,
        "required_consecutive_failures_after": REQUIRED_STREAK,
        "latency_basis": "t_stable_block",
        "started_at": now_iso(),
    }
    try:
        set_revoked_identity(False)
        apply_yaml(listening_deployment_yaml(workload))
        run(["wait", "--for=condition=Available", f"deployment/{workload}", "-n", NAMESPACE, "--timeout=60s"])
        time.sleep(3)
        ips = pod_ips(workload)
        trial["pod_ips_before"] = ips
        if not ips:
            raise RuntimeError("workload has no pod IPs")

        pre_streak, pre_first, pre_last, pre_samples = consecutive_probe_streak(ips[0], True, timeout=45)
        trial["pre_successful_probe_streak"] = pre_streak
        trial["t_pre_success_streak_start"] = pre_first
        trial["t_pre_success_streak_confirmed"] = pre_last
        trial["pre_probe_samples"] = pre_samples
        if pre_streak < REQUIRED_STREAK:
            raise RuntimeError("could not establish five consecutive successful pre-quarantine probes")

        apply_yaml(ata_yaml(name, workload))
        poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED",
            timeout=30,
        )

        trial["t0"] = now_iso()
        set_revoked_identity(True)
        _, detected_at, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=60,
        )
        trial["t_decision"] = detected_at
        poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("currentEnforcementAction") == "quarantine",
            timeout=30,
        )

        post_streak, first_failed, stable_block, post_samples = consecutive_probe_streak(ips[0], False, timeout=45)
        trial["post_consecutive_failed_probe_streak"] = post_streak
        trial["t_first_failed_probe"] = first_failed
        trial["t_stable_block"] = stable_block
        trial["t_effective"] = stable_block
        trial["post_probe_samples"] = post_samples
        trial["real_network_block_confirmed"] = post_streak >= REQUIRED_STREAK
        if post_streak < REQUIRED_STREAK:
            raise RuntimeError("quarantine did not produce five consecutive failed probes")
        trial["status"] = "ok"
    except Exception as exc:
        trial["status"] = "error"
        trial["error"] = str(exc)
    finally:
        set_revoked_identity(False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "networkpolicy", f"trustgap-quarantine-{workload}"])
        delete_ignore(["delete", "deployment", workload])
    trial["finished_at"] = now_iso()
    return trial


def completed_reps(path: pathlib.Path) -> set[int]:
    if not path.exists():
        return set()
    done = set()
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("campaign_id") == CAMPAIGN_ID and rec.get("status") == "ok":
            done.add(int(rec.get("rep")))
    return done


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=30)
    parser.add_argument("--out", default=f"quarantine_stable_trials_{CAMPAIGN_ID}.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    done = completed_reps(out_path)
    ensure_prober_pod()
    for rep in range(args.n):
        if rep in done:
            print(f"[quarantine-stable] skipping completed rep={rep}", file=sys.stderr)
            continue
        print(f"[quarantine-stable] rep={rep + 1}/{args.n}", file=sys.stderr)
        trial = run_trial(rep)
        print(
            f"  -> {trial.get('status')} pre={trial.get('pre_successful_probe_streak')} post={trial.get('post_consecutive_failed_probe_streak')}",
            file=sys.stderr,
        )
        with out_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(trial) + "\n")
    print(f"done. results written to {out_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
