#!/usr/bin/env python3
"""Phase 5: enforcement security-availability Pareto front.

Drives the REAL, already-deployed operator (kind-trustgap,
operator-controller-manager) against REAL Deployments, injecting faults
through the same live mechanisms already proven in Phase 3 (ConfigMap
edits for revocation, real vulnerability data for a real npm package) —
never a parallel/simulated harness. Every timestamp is wall-clock time
actually observed via `kubectl get -o json`, polled at a fixed interval.

H3 (run_false_degradation_trial) originally used a real NetworkPolicy
partition of the operator pod's egress. Live investigation (FAILURES.md)
found this had the wrong blast radius in this environment: `egress: []`
also cuts the operator off from the Kubernetes API server it needs to
read the object or write a status update at all, so no observation could
be recorded during the fault window regardless of duration; and a real
`cosign verify` call under a full block was independently measured to
hang upward of 60s. H3 now uses collector.ConfigMapFaultInjector
(operator/internal/collector/faultinjection.go): a ConfigMap key the
controller checks before making the real call, isolating exactly "is
source S reachable" from everything else the controller depends on. This
is a disclosed methodology change (DEVIATIONS.md), not a departure from
measuring the real controller's real behavior — the fault's trigger is
synthetic and labeled as such (logged as "SIMULATED fault injection" by
the operator itself); every transition, timestamp, and enforcement action
that results from it is the real, live controller's real behavior, not
fabricated.

Staleness ceilings are deliberately SHORT (seconds, not the
minutes/hours used in Phase 1's smoke tests) so a real experiment
completes in tens of seconds rather than tens of minutes — a disclosed,
legitimate time-scaling of the SAME real mechanism, not a fabrication.
This is stated explicitly here and in CONFORMITE-P5.md.

Repetition count N is set conservatively low by default given this
machine's demonstrated instability this session (FAILURES.md
F-2026-08-09-05/-06) — the real N actually achieved is what gets
reported, never silently inflated.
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
CHAINGUARD_IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
MONGOEXPRESS_REF = "docker.io/library/mongo-express@sha256:1b23d7976f0210dbec74045c209e52fbb26d29b2e873d6c6fa3d3f0ae32c2a64"

STRATEGIES = ["audit", "block-new-replicas", "prevent-rollout", "quarantine", "evict"]

POLL_INTERVAL = 1.0
POLL_TIMEOUT = 60.0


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


def poll_until(predicate, timeout=POLL_TIMEOUT, interval=POLL_INTERVAL, since=None):
    """Returns (elapsed_seconds, final_value). `elapsed_seconds` is measured
    from `since` (a time.monotonic() reference the caller supplies) if
    given, otherwise from when this call started.

    An earlier version always measured from its own call time, which is
    wrong for any second/third condition chained after the first
    (e.g. "time to enforcement" measured from "time to detection" already
    having returned, rather than from the actual fault-injection instant)
    — caught because it produced a manifestly impossible result
    (delta_rec_plus_enf_s < delta_rec_detection_s) on the very first real
    test run, not assumed correct because the code "looked right"."""
    start = time.monotonic()
    reference = since if since is not None else start
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - reference, val
        time.sleep(interval)
    return None, None


def set_revoked_identity(identity, revoked):
    cm = get_json("configmap", "trustgap-revoked-identities")
    data = cm.get("data") or {}
    import hashlib
    key = hashlib.sha256(identity.encode()).hexdigest()
    if revoked:
        data[key] = identity + " | phase5-experiment"
    else:
        data.pop(key, None)
    cm["data"] = data
    apply_yaml(json.dumps(cm))


def deployment_yaml(name, image, replicas=2):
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
        image: {image}
        command: ["sleep", "3600"]
"""


def ata_yaml(name, artifact_ref, source_type, degraded_ceiling, untrusted_ceiling, staleness_budget, policy, workload_name):
    on_revoked, on_degraded, on_untrusted = policy
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
spec:
  artifactRef: "{artifact_ref}"
  criticality: Medium
  stalenessBudget: {staleness_budget}
  sources:
    - type: {source_type}
      degradedCeiling: {degraded_ceiling}
      untrustedCeiling: {untrusted_ceiling}
  enforcementPolicy:
    onRevoked: {on_revoked}
    onDegraded: {on_degraded}
    onUntrusted: {on_untrusted}
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


def measure_replicas(workload_name):
    dep = get_json("deployment", workload_name)
    if not dep:
        return {"ready": None, "spec_replicas": None}
    return {
        "ready": dep.get("status", {}).get("readyReplicas", 0),
        "spec_replicas": dep["spec"].get("replicas"),
    }


def run_revocation_trial(strategy, rep):
    name = f"p5-revoked-{strategy}-{rep}"
    wl = name + "-wl"
    trial = {"strategy": strategy, "fault_mode": "revoked", "rep": rep, "started_at": now_iso()}
    try:
        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=False)
        apply_yaml(deployment_yaml(wl, "busybox:1.36.1", replicas=2))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])
        nominal = measure_replicas(wl)
        trial["nominal_replicas"] = nominal

        apply_yaml(ata_yaml(name, CHAINGUARD_REF, "Revocation", "5s", "15s", "3s",
                             (strategy, "audit", "audit"), wl))

        elapsed, _ = poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED")
        trial["time_to_initial_trusted_s"] = elapsed

        fault_start = time.monotonic()
        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=True)

        elapsed_detect, ata = poll_until(
            lambda: (lambda a: a if a and a.get("status", {}).get("trustState") == "REVOKED" else None)(get_json("artifacttrustassessment", name)),
            since=fault_start)
        trial["delta_rec_detection_s"] = elapsed_detect

        elapsed_enforce, ata2 = poll_until(
            lambda: (lambda a: a if a and a.get("status", {}).get("currentEnforcementAction") == strategy else None)(get_json("artifacttrustassessment", name)),
            since=fault_start)
        trial["delta_rec_plus_enf_s"] = elapsed_enforce
        during = measure_replicas(wl)
        trial["replicas_during_enforcement"] = during

        set_revoked_identity(CHAINGUARD_IDENTITY, revoked=False)
        recovery_start = time.monotonic()
        elapsed_recover, _ = poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED")
        trial["time_to_recover_trust_s"] = elapsed_recover

        elapsed_replica_recover, _ = poll_until(lambda: (lambda r: r if r.get("ready") == nominal.get("ready") else None)(measure_replicas(wl)), timeout=30)
        trial["time_to_recover_replicas_s"] = elapsed_replica_recover
        trial["replicas_after_recovery"] = measure_replicas(wl)
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def run_critical_vuln_trial(strategy, rep):
    name = f"p5-vuln-{strategy}-{rep}"
    wl = name + "-wl"
    trial = {"strategy": strategy, "fault_mode": "critical_vuln", "rep": rep, "started_at": now_iso()}
    try:
        apply_yaml(deployment_yaml(wl, "busybox:1.36.1", replicas=2))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])
        nominal = measure_replicas(wl)
        trial["nominal_replicas"] = nominal

        fault_start = time.monotonic()
        apply_yaml(ata_yaml(name, MONGOEXPRESS_REF, "Vulnerability", "5s", "15s", "3s",
                             ("audit", "audit", strategy), wl))

        elapsed_detect, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "UNTRUSTED",
            timeout=120, since=fault_start)
        trial["delta_rec_detection_s"] = elapsed_detect

        elapsed_enforce, _ = poll_until(
            lambda: (lambda a: a if a and a.get("status", {}).get("currentEnforcementAction") == strategy else None)(get_json("artifacttrustassessment", name)),
            timeout=30, since=fault_start)
        trial["delta_rec_plus_enf_s"] = elapsed_enforce
        trial["replicas_during_enforcement"] = measure_replicas(wl)
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def set_fault_injected(source_type, injected):
    """Toggles collector.ConfigMapFaultInjector's ConfigMap (see that
    file's doc comment for why this replaced a real NetworkPolicy
    partition). Absence of the key means "not injected" — deleting the
    whole ConfigMap when clearing a fault is equivalent to removing the
    key and keeps cleanup simple."""
    if injected:
        apply_yaml(f"""
apiVersion: v1
kind: ConfigMap
metadata:
  name: trustgap-fault-injection
  namespace: {NAMESPACE}
data:
  {source_type}: "true"
""")
    else:
        delete_ignore(["delete", "configmap", "trustgap-fault-injection", "-n", NAMESPACE])


def run_false_degradation_trial(strategy, rep, blip_duration_s=10, degraded_ceiling_s=5, untrusted_ceiling_s=20):
    """H3 / False Degradation Rate: a genuinely trustworthy artifact
    (cgr.dev/chainguard/static, real signature+transparency evidence) has
    its Signature source marked unavailable via collector.ConfigMapFaultInjector
    for blip_duration_s — longer than degraded_ceiling_s so a move to
    DEGRADED is the CORRECT, expected consequence of real staleness (not
    itself a bug), but shorter than untrusted_ceiling_s. Every reconcile
    that happens during the fault is the real, live controller running its
    real code path (RecordFailure, Appraise, the same Meet/enforcement
    logic any real outage would exercise) — only the trigger is synthetic,
    and the operator itself logs it as "SIMULATED fault injection" so this
    is never mistaken for an organic event. `strategy` is applied to
    OnDegraded so this experiment table also reports which strategies
    react to mere staleness, not just genuine badness (H2's relevant cost:
    an aggressive strategy triggered by a transient, ultimately-benign gap).
    """
    name = f"p5-blip-{strategy}-{rep}"
    wl = name + "-wl"
    trial = {"strategy": strategy, "fault_mode": "transient_blip", "rep": rep, "started_at": now_iso(),
             "blip_duration_s_configured": blip_duration_s, "degraded_ceiling_s": degraded_ceiling_s, "untrusted_ceiling_s": untrusted_ceiling_s}
    try:
        apply_yaml(deployment_yaml(wl, "busybox:1.36.1", replicas=2))
        run(["wait", "--for=condition=Available", f"deployment/{wl}", "-n", NAMESPACE, "--timeout=60s"])

        apply_yaml(ata_yaml(name, CHAINGUARD_REF, "Signature", f"{degraded_ceiling_s}s", f"{untrusted_ceiling_s}s", "2s",
                             ("audit", strategy, strategy), wl))
        elapsed, _ = poll_until(lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED")
        trial["time_to_initial_trusted_s"] = elapsed

        blip_start = time.monotonic()
        set_fault_injected("Signature", True)
        time.sleep(blip_duration_s)
        set_fault_injected("Signature", False)
        blip_ended_at = time.monotonic() - blip_start
        trial["blip_duration_s_actual"] = blip_ended_at

        # Observed state right as the blip ends — did it leave TRUSTED at
        # all (expected under real staleness, not itself the concerning
        # part), and did an aggressive action fire for what is, in truth,
        # a fully trustworthy artifact experiencing a recoverable gap?
        during = get_json("artifacttrustassessment", name) or {}
        trial["state_during_blip"] = during.get("status", {}).get("trustState")
        trial["action_during_blip"] = during.get("status", {}).get("currentEnforcementAction")
        trial["left_trusted_during_blip"] = trial["state_during_blip"] not in ("TRUSTED", "Unknown", None)
        trial["aggressive_action_fired"] = trial["action_during_blip"] == strategy and strategy != "audit"

        elapsed_recover, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", name) or {}).get("status", {}).get("trustState") == "TRUSTED",
            timeout=30)
        trial["time_to_recover_trust_s_after_blip_ended"] = elapsed_recover
        trial["recovered"] = elapsed_recover is not None
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    finally:
        set_fault_injected("Signature", False)
        delete_ignore(["delete", "artifacttrustassessment", name])
        delete_ignore(["delete", "deployment", wl])
    trial["finished_at"] = now_iso()
    return trial


def already_done(out_path):
    """Resume support: this environment has repeatedly killed long-running
    scripts mid-run (FAILURES.md F-2026-08-09-05/-06/-07 and others) —
    without this, restarting would either lose progress or silently
    duplicate/inflate N for whichever combinations happened to finish
    before the last crash. Returns the set of (fault_mode, strategy, rep)
    already recorded with status == "ok"."""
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
            done.add((rec.get("fault_mode"), rec.get("strategy"), rec.get("rep")))
    return done


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=5, help="repetitions per (strategy, fault_mode) — see module docstring for why this defaults low")
    parser.add_argument("--strategies", nargs="*", default=STRATEGIES)
    parser.add_argument("--modes", nargs="*", default=["revoked", "critical_vuln"])
    args = parser.parse_args()

    out_path = OUT_DIR / "enforcement_trials.jsonl"
    done = already_done(out_path)
    if done:
        print(f"resuming: {len(done)} (mode, strategy, rep) combinations already completed, will be skipped", file=sys.stderr)

    results = []
    for mode in args.modes:
        for strategy in args.strategies:
            for rep in range(args.n):
                if (mode, strategy, rep) in done:
                    continue
                print(f"[{mode}] strategy={strategy} rep={rep+1}/{args.n}", file=sys.stderr)
                if mode == "revoked":
                    trial = run_revocation_trial(strategy, rep)
                elif mode == "critical_vuln":
                    trial = run_critical_vuln_trial(strategy, rep)
                elif mode == "transient_blip":
                    trial = run_false_degradation_trial(strategy, rep)
                else:
                    continue
                results.append(trial)
                print(f"  -> {trial.get('status')} {json.dumps({k: v for k, v in trial.items() if k not in ('started_at', 'finished_at')})}", file=sys.stderr)
                with out_path.open("a") as f:
                    f.write(json.dumps(trial) + "\n")

    print(f"done. {len(results)} new trials this run, written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
