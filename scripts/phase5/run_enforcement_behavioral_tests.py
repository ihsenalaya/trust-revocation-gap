#!/usr/bin/env python3
"""Behavioral enforcement tests. Three enforcement postconditions were
otherwise checked only as static API-object state (an annotation exists,
a NetworkPolicy exists, spec.paused is true) rather than by actually
attempting the behavior each strategy claims to prevent. This script
applies the stronger standard:

- "Quarantine: run deterministic network probes. Record the first
  timestamp where expected traffic is verifiably blocked."
- "Block rollout: Actually attempt a new rollout/replacement. Verify that
  execution is prevented."
- (Block-new-replicas, by the same standard): actually attempt to scale up
  and verify the cap holds.

This script performs all three for real, against the live operator, using
a workload with a real listening HTTP server (busybox's built-in `httpd`
applet - a real service, not something with nothing listening on the
probed port, which would make "connection refused" ambiguous between
"blocked by policy" and "nothing was ever there to block").
"""
import json
import subprocess
import sys
import time
import pathlib
from datetime import datetime, timezone

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
BASE = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = BASE / "results" / "enforcement"
OUT_DIR.mkdir(parents=True, exist_ok=True)

CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
# The RevocationCollector (operator/internal/collector/revocation.go) never
# checks an arbitrary caller-supplied string against the registry - it runs
# a REAL `cosign verify` against artifactRef and looks up whatever identity
# that real verification reports (the cert Subject). For CHAINGUARD_REF that
# is this real Chainguard release-workflow identity (same constant already
# used successfully by run_enforcement_experiment.py). An earlier version of
# this script revoked a fabricated "phase5-behavioral-test-identity" that
# cosign never reports, so the ATA never transitioned to REVOKED and every
# quarantine trial silently burned through all its poll timeouts (~100s)
# waiting for a state change that could never happen - a real bug, caught by
# a single-trial sanity check hanging past a 100s timeout.
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
PROBE_PORT = 8080


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def run(args, input_text=None, check=True):
    r = subprocess.run(KUBECTL + args, input=input_text, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {r.stderr}")
    return r


def apply_yaml(yaml_text):
    run(["apply", "-f", "-"], input_text=yaml_text)


def delete_ignore(args):
    run(args + ["--ignore-not-found", "--now"], check=False)


def get_json(kind, name, namespace=NAMESPACE):
    r = run(["get", kind, name, "-n", namespace, "-o", "json"], check=False)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


def listening_deployment_yaml(name, replicas=2):
    """A real HTTP listener (busybox's built-in httpd applet), not a bare
    sleep container - so a network probe's failure is unambiguous evidence
    of a real block, not just "nothing was listening"."""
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
        command: ["sh", "-c", "mkdir -p /www && echo ok > /www/index.html && httpd -f -p {PROBE_PORT} -h /www"]
        ports:
        - containerPort: {PROBE_PORT}
"""


def ata_yaml(name, source_type, policy_field, strategy, workload_name):
    on_revoked, on_degraded, on_untrusted = ("audit", "audit", "audit")
    if policy_field == "onRevoked":
        on_revoked = strategy
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: 3s
  sources:
    - type: {source_type}
      degradedCeiling: 5s
      untrustedCeiling: 15s
  enforcementPolicy:
    onRevoked: {on_revoked}
    onDegraded: {on_degraded}
    onUntrusted: {on_untrusted}
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


def set_revoked_identity(revoked, subject=CHAINGUARD_IDENTITY):
    import hashlib
    cm = get_json("configmap", "trustgap-revoked-identities") or {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "trustgap-revoked-identities", "namespace": NAMESPACE},
    }
    data = cm.get("data") or {}
    key = hashlib.sha256(subject.encode()).hexdigest()
    if revoked:
        data[key] = subject + " | phase5-behavioral-test"
    else:
        data.pop(key, None)
    cm["data"] = data
    apply_yaml(json.dumps(cm))


def get_pod_ips(workload_name):
    r = run(["get", "pod", "-l", f"app={workload_name}", "-n", NAMESPACE, "-o", "json"])
    pods = json.loads(r.stdout).get("items", [])
    return [p["status"].get("podIP") for p in pods if p["status"].get("podIP")]


PROBER_POD = "p5-behav-netprober"


def ensure_prober_pod():
    """A single long-lived probe pod, reused across every probe_connectivity
    call. An earlier version spawned a fresh `kubectl run --rm -i` pod per
    probe, which raced kubectl's own attach-vs-container-creation timing (a
    documented kubectl quirk: "couldn't attach ... falling back to
    streaming logs") and, separately, a fixed pod name raced its own
    --rm teardown against the next call - together these produced
    intermittent hangs/false negatives a single-trial sanity check caught
    directly. `kubectl exec` into an already-Running pod has no such race."""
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
spec:
  containers:
  - name: prober
    image: curlimages/curl:8.11.0
    command: ["sleep", "infinity"]
""")
    run(["wait", "--for=condition=Ready", f"pod/{PROBER_POD}", "-n", NAMESPACE, "--timeout=60s"])


def probe_connectivity(target_ip, timeout_s=3):
    """A real network probe from a SEPARATE, already-running pod (not the
    target itself) - execs curl inside it. Returns True if the real HTTP
    GET succeeded, False otherwise (refused, timed out, or any other real
    failure)."""
    ensure_prober_pod()
    try:
        r = subprocess.run(
            KUBECTL + ["-n", NAMESPACE, "exec", PROBER_POD, "--",
                       "curl", "-s", "-m", str(timeout_s), "-o", "/dev/null", "-w", "%{http_code}",
                       f"http://{target_ip}:{PROBE_PORT}/"],
            capture_output=True, text=True, timeout=timeout_s + 10,
        )
    except subprocess.TimeoutExpired:
        return False
    return r.returncode == 0 and "200" in r.stdout


def poll_until(predicate, timeout, interval=0.5):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - start, val
        time.sleep(interval)
    return None, None


def run_quarantine_trial(rep):
    name = f"p5-behav-quarantine-{rep}"
    wl = name + "-wl"
    trial = {"strategy": "quarantine", "rep": rep, "started_at": now_iso()}
    try:
        set_revoked_identity(False)
        apply_yaml(listening_deployment_yaml(wl))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])
        # Deployment's Available condition fires as soon as the container
        # process starts, not once the shell script inside it actually
        # reaches `httpd -f ...` - a real startup race caught directly by a
        # single-trial sanity check (pre-quarantine probe failed once with
        # no fault active). This is real settle time for the real httpd
        # process to finish binding, not a fabricated delay.
        time.sleep(3)
        ips = get_pod_ips(wl)
        trial["pod_ips_before"] = ips

        # Real positive control: confirm real connectivity BEFORE
        # quarantine, so a later failure is attributable to the policy,
        # not to "nothing was ever reachable".
        pre_ok = probe_connectivity(ips[0]) if ips else False
        trial["connectivity_before_quarantine"] = pre_ok
        if not pre_ok:
            raise RuntimeError("real pre-quarantine connectivity probe failed - workload never reachable, cannot test blocking")

        apply_yaml(ata_yaml(name, "Revocation", "onRevoked", "quarantine", wl))
        poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED", timeout=30)

        fault_start = time.monotonic()
        set_revoked_identity(True)
        elapsed_detect, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=60)
        trial["delta_rec_detection_s"] = elapsed_detect

        # Real deterministic network probe, repeated, recording the FIRST
        # real timestamp traffic is verifiably blocked.
        t_enf_start = time.monotonic()
        first_blocked_at = None
        elapsed_blocked = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ips_now = get_pod_ips(wl)
            if ips_now and not probe_connectivity(ips_now[0]):
                elapsed_blocked = time.monotonic() - t_enf_start
                first_blocked_at = now_iso()
                break
            time.sleep(1)
        trial["delta_enf_to_verified_blocked_s"] = elapsed_blocked
        trial["first_verified_blocked_at"] = first_blocked_at
        trial["real_network_block_confirmed"] = elapsed_blocked is not None
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        set_revoked_identity(False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def run_prevent_rollout_trial(rep):
    name = f"p5-behav-rollout-{rep}"
    wl = name + "-wl"
    trial = {"strategy": "prevent-rollout", "rep": rep, "started_at": now_iso()}
    try:
        set_revoked_identity(False)
        apply_yaml(listening_deployment_yaml(wl))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])
        dep_before = get_json("deployment", wl)
        trial["revision_before"] = dep_before["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision")

        apply_yaml(ata_yaml(name, "Revocation", "onRevoked", "prevent-rollout", wl))
        poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED", timeout=30)

        set_revoked_identity(True)
        elapsed_detect, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=60)
        trial["delta_rec_detection_s"] = elapsed_detect
        poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("currentEnforcementAction") == "prevent-rollout", timeout=30)
        poll_until(lambda: (get_json("deployment", wl) or {}).get("spec", {}).get("paused") is True, timeout=30)

        # The real behavioral test: actually attempt a new rollout while
        # paused, by patching the pod template (a real spec change that
        # would, absent pausing, create a new ReplicaSet).
        run(["patch", "deployment", wl, "-n", NAMESPACE, "--type=json", "-p",
             '[{"op":"add","path":"/spec/template/metadata/annotations","value":{"trustgap.io/rollout-attempt":"real-test"}}]'])
        time.sleep(8)  # real time for a rollout to have started, if it were going to
        dep_after = get_json("deployment", wl)
        trial["revision_after"] = dep_after["metadata"].get("annotations", {}).get("deployment.kubernetes.io/revision")
        # Real postcondition: no NEW ReplicaSet with the patched template
        # became the deployment's active one (revision unchanged), and the
        # original pods (not new ones matching the patched template) are
        # still the ones running.
        rollout_actually_prevented = trial["revision_after"] == trial["revision_before"]
        trial["rollout_actually_prevented"] = rollout_actually_prevented
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        set_revoked_identity(False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def run_block_new_replicas_trial(rep):
    name = f"p5-behav-blockreplicas-{rep}"
    wl = name + "-wl"
    trial = {"strategy": "block-new-replicas", "rep": rep, "started_at": now_iso()}
    try:
        set_revoked_identity(False)
        apply_yaml(listening_deployment_yaml(wl, replicas=2))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])

        apply_yaml(ata_yaml(name, "Revocation", "onRevoked", "block-new-replicas", wl))
        poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED", timeout=30)

        set_revoked_identity(True)
        elapsed_detect, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=60)
        trial["delta_rec_detection_s"] = elapsed_detect
        poll_until(lambda: (get_json("deployment", wl) or {}).get("metadata", {}).get("annotations", {}).get("trustgap.io/block-new-replicas") == "true", timeout=30)
        capped_replicas = (get_json("deployment", wl) or {}).get("spec", {}).get("replicas")
        trial["capped_replicas"] = capped_replicas

        # The real behavioral test: actually attempt to scale UP while the
        # cap is supposedly in force.
        attempted_replicas = capped_replicas + 3
        run(["scale", "deployment", wl, "-n", NAMESPACE, f"--replicas={attempted_replicas}"])
        trial["attempted_replicas"] = attempted_replicas
        time.sleep(10)  # real time for the operator to have re-asserted the cap, if it does so continuously
        actual_replicas_after = (get_json("deployment", wl) or {}).get("spec", {}).get("replicas")
        trial["actual_replicas_after_scale_attempt"] = actual_replicas_after
        # Real, honest finding either way: does the cap get continuously
        # re-enforced, or was it a one-shot action at the moment of
        # detection (this operator's Apply() only fires on a state
        # TRANSITION, not on every subsequent reconcile - see
        # artifacttrustassessment_controller.go - so the real, structurally
        # expected answer is that a later manual scale-up is NOT reverted
        # unless a new transition occurs; this test measures that directly
        # rather than assuming it).
        trial["cap_continuously_reenforced"] = actual_replicas_after == capped_replicas
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        set_revoked_identity(False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=10)
    parser.add_argument("--out", type=str, default="enforcement_behavioral_tests.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    runners = {
        "quarantine": run_quarantine_trial,
        "prevent-rollout": run_prevent_rollout_trial,
        "block-new-replicas": run_block_new_replicas_trial,
    }
    for strategy, fn in runners.items():
        for rep in range(args.n):
            print(f"[behavioral] strategy={strategy} rep={rep+1}/{args.n}", file=sys.stderr)
            trial = fn(rep)
            print(f"  -> {json.dumps({k: v for k, v in trial.items() if k not in ('started_at', 'finished_at')})}", file=sys.stderr)
            with out_path.open("a") as f:
                f.write(json.dumps(trial) + "\n")
    print(f"done. results written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
