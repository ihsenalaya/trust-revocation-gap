#!/usr/bin/env python3
"""Final-campaign (trg-v4-final) E1/E2 digest-postcondition experiments.

Runs the controlled evidence source against a real Deployment whose
container image matches the revoked artifact digest. Success is never inferred
from readyReplicas. A trial is successful only when the live cluster contains
zero Running Pods of the selected workload using the revoked digest.
The later runtime instrumentation records a separate container-stop endpoint.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone


BASE = pathlib.Path(__file__).resolve().parent.parent.parent
PHASE10_OUT = BASE / "results" / "phase10"
ENFORCEMENT_OUT = BASE / "results" / "enforcement"
PHASE10_OUT.mkdir(parents=True, exist_ok=True)
ENFORCEMENT_OUT.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CAMPAIGN_ID = "trg-v4-final"
TARGET_REF = "docker.io/library/busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
LOCAL_PORT = 18766
PROBE_INTERVAL_S = 0.25
STABLE_ZERO_S = 1.0


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(value: str | None):
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def digest_from_ref(ref: str) -> str:
    return ref.split("@sha256:", 1)[1]


def run(args, input_text=None, check=True):
    result = subprocess.run(KUBECTL + args, input=input_text, capture_output=True, text=True)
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


def list_pods(workload_name: str) -> list[dict]:
    result = run(["get", "pod", "-l", f"app={workload_name}", "-n", NAMESPACE, "-o", "json"], check=False)
    if result.returncode != 0:
        raise RuntimeError(f"cannot observe workload Pods: {result.stderr}")
    return json.loads(result.stdout)["items"]


def pod_summary(pod: dict) -> dict:
    statuses = pod.get("status", {}).get("containerStatuses") or []
    specs = pod.get("spec", {}).get("containers") or []
    return {
        "name": pod["metadata"]["name"],
        "uid": pod["metadata"]["uid"],
        "phase": pod.get("status", {}).get("phase"),
        "pod_ip": pod.get("status", {}).get("podIP"),
        "spec_images": [c.get("image") for c in specs],
        "image_ids": [s.get("imageID") for s in statuses],
    }


def pod_uses_digest(pod: dict, digest: str) -> bool:
    if pod.get("status", {}).get("phase") != "Running":
        return False
    summary = pod_summary(pod)
    needle = "sha256:" + digest
    return any(needle in (value or "") for value in summary["spec_images"] + summary["image_ids"])


def is_fresh_running(pod: dict, digest: str) -> bool:
    """Running, matches digest, AND not already terminating (no deletionTimestamp) -
    excludes a straggler Pod from a PREVIOUS trial that has not fully exited yet
    (a Terminating Pod still reports phase=Running until it actually stops), which
    would otherwise contaminate this trial's pre-revocation baseline."""
    return pod_uses_digest(pod, digest) and not pod.get("metadata", {}).get("deletionTimestamp")


def running_pods_using_digest(workload_name: str, digest: str) -> list[dict]:
    return [pod_summary(p) for p in list_pods(workload_name) if pod_uses_digest(p, digest)]


# default: `sleep` as PID 1 ignores SIGTERM, so the kubelet waits the full
# default 30 s grace period before SIGKILL (the trg-v4-final configuration).
TERMINATION_PROFILES = {
    "default": {"grace": None, "command": '["sleep", "3600"]'},
    "grace0": {"grace": 0, "command": '["sleep", "3600"]'},
    "sigterm": {"grace": None, "command": '["sh", "-c", "trap \'exit 0\' TERM; sleep 3600 & wait"]'},
}


def deployment_yaml(name: str, image: str, replicas=2, profile="default") -> str:
    spec = TERMINATION_PROFILES[profile]
    grace_line = "" if spec["grace"] is None else f"\n      terminationGracePeriodSeconds: {spec['grace']}"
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
    spec:{grace_line}
      containers:
      - name: app
        image: {image}
        command: {spec["command"]}
"""


def running_workload_containers(node: str, workload_name: str) -> list[dict]:
    """Container-runtime view (crictl on the kind node) of running containers of the workload."""
    result = subprocess.run(["docker", "exec", node, "crictl", "ps", "-o", "json"], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"crictl ps on {node} failed: {result.stderr}")
    found = []
    for c in json.loads(result.stdout).get("containers", []):
        labels = c.get("labels", {})
        if (labels.get("io.kubernetes.pod.namespace") == NAMESPACE
                and labels.get("io.kubernetes.pod.name", "").startswith(workload_name + "-")
                and c.get("state") == "CONTAINER_RUNNING"):
            found.append({"container_id": c["id"], "pod_name": labels.get("io.kubernetes.pod.name"),
                          "pod_uid": labels.get("io.kubernetes.pod.uid")})
    return found


def runtime_watcher(nodes: list[str], workload_name: str, result: dict, stop_event: threading.Event):
    """Records the first time, after start, that no workload container is running on any node
    (held for STABLE_ZERO_S), independently of the API-server view of Pod objects."""
    stable_start = None
    first_zero_at = None
    while not stop_event.is_set():
        try:
            running = [c for n in nodes for c in running_workload_containers(n, workload_name)]
        except Exception as exc:
            result["runtime_watch_error"] = str(exc)
            return
        now = now_iso()
        if running:
            result["t_last_runtime_container_running"] = now
            stable_start = None
            first_zero_at = None
        else:
            if stable_start is None:
                stable_start = time.monotonic()
                first_zero_at = now
            if time.monotonic() - stable_start >= STABLE_ZERO_S:
                result["t_first_no_runtime_container_running"] = first_zero_at
                result["t_no_runtime_container_running"] = now
                return
        time.sleep(PROBE_INTERVAL_S)


def ata_yaml(name: str, workload_name: str, artifact_ref: str) -> str:
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {name}
  namespace: {NAMESPACE}
  labels:
    campaign: {CAMPAIGN_ID}
spec:
  artifactRef: "{artifact_ref}"
  criticality: Critical
  stalenessBudget: 5s
  schedulingStrategy: PeriodicUniform
  sources:
    - type: ControlledEvidence
      degradedCeiling: 3s
      untrustedCeiling: 10s
  enforcementPolicy:
    onRevoked: evict
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: {workload_name}
    namespace: {NAMESPACE}
"""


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


def http_get_local(path: str, timeout=3):
    with urllib.request.urlopen(f"http://127.0.0.1:{LOCAL_PORT}{path}", timeout=timeout) as response:
        return json.loads(response.read())


def prober(subject_enc: str, expected_version: int, result: dict, stop_event: threading.Event):
    while not stop_event.is_set():
        try:
            resp = http_get_local(f"/evidence/{subject_enc}", timeout=3)
            if resp["statement"]["version"] >= expected_version:
                result["first_successful_retrieval_at"] = now_iso()
                return
        except Exception:
            pass
        time.sleep(0.02)


def poll_until(predicate, timeout: float, interval=PROBE_INTERVAL_S, since=None):
    start = time.monotonic()
    reference = since if since is not None else start
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - reference, now_iso(), val
        time.sleep(interval)
    return None, None, None


def source_timestamp(ata: dict, source_type="ControlledEvidence") -> str | None:
    for src in (ata.get("status", {}) or {}).get("sourceStates", []):
        if src.get("type") == source_type:
            return src.get("evidenceTimestamp")
    return None


def wait_for_available(workload_name: str):
    run(["wait", "--for=condition=Available", f"deployment/{workload_name}", "-n", NAMESPACE, "--timeout=90s"])


def wait_for_no_stale_terminating(workload_name: str, digest: str, timeout=60):
    """Blocks until no Pod of this workload matching `digest` is still Terminating.
    A prior trial's Pod can remain under its own termination grace period (up to
    30 s in the default profile) after that trial has returned; without this wait,
    the next trial's pre-revocation baseline could pick up that straggler (still
    phase=Running) and its stale deletionTimestamp alongside the genuinely new
    Pods, contaminating any measurement derived from `before`."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        pods = list_pods(workload_name)
        stale = [p for p in pods if pod_uses_digest(p, digest) and p["metadata"].get("deletionTimestamp")]
        if not stale:
            return
        time.sleep(PROBE_INTERVAL_S)
    raise RuntimeError(f"stale terminating pod(s) of {workload_name} still present after {timeout}s")


def prepare_trial(ata_name: str, workload_name: str, artifact_ref: str, profile="default"):
    subject_enc = urllib.parse.quote(artifact_ref, safe="")
    http_post_local(f"/admin/restore/{subject_enc}")
    apply_yaml(deployment_yaml(workload_name, artifact_ref, replicas=2, profile=profile))
    run(["scale", "deployment", workload_name, "-n", NAMESPACE, "--replicas=2"], check=False)
    wait_for_available(workload_name)
    digest = digest_from_ref(artifact_ref)
    wait_for_no_stale_terminating(workload_name, digest)
    apply_yaml(ata_yaml(ata_name, workload_name, artifact_ref))
    _, _, trusted = poll_until(
        lambda: (get_json("artifacttrustassessment", ata_name) or {}).get("status", {}).get("trustState") == "TRUSTED",
        timeout=45,
    )
    if not trusted:
        raise RuntimeError("ATA did not reach TRUSTED before the trial")


def wait_for_digest_absence(workload_name: str, digest: str, timeout=90, last_running_at=None, last_matches=None):
    start = time.monotonic()
    stable_start = None
    first_zero_at = None
    last_matches = last_matches or []
    while time.monotonic() - start < timeout:
        matches = running_pods_using_digest(workload_name, digest)
        now = now_iso()
        if matches:
            last_running_at = now
            last_matches = matches
            stable_start = None
            first_zero_at = None
        else:
            if stable_start is None:
                stable_start = time.monotonic()
                first_zero_at = now
            if time.monotonic() - stable_start >= STABLE_ZERO_S:
                return {
                    "t_first_no_revoked_digest_running": first_zero_at,
                    "t_no_revoked_digest_running": now,
                    "t_last_revoked_digest_running": last_running_at,
                    "last_revoked_digest_matches": last_matches,
                    "all_matching_pods_after": [],
                }
        time.sleep(PROBE_INTERVAL_S)
    return None


def wait_for_original_pods_gone(workload_name: str, digest: str, before_uids: set[str], timeout=75, since=None):
    start = time.monotonic()
    reference = since if since is not None else start
    last_running_at = None
    last_matches = []
    deletion = {}
    while time.monotonic() - start < timeout:
        pods = list_pods(workload_name)
        digest_matches = [pod_summary(p) for p in pods if pod_uses_digest(p, digest)]
        if digest_matches:
            last_running_at = now_iso()
            last_matches = digest_matches
        for p in pods:
            meta = p["metadata"]
            if meta["uid"] in before_uids and meta.get("deletionTimestamp") and meta["uid"] not in deletion:
                deletion[meta["uid"]] = {
                    "deletion_timestamp": meta["deletionTimestamp"],
                    "deletion_grace_period_s": meta.get("deletionGracePeriodSeconds"),
                    "first_observed_deleting_at": now_iso(),
                }
        if before_uids.isdisjoint({p["metadata"]["uid"] for p in pods}):
            return time.monotonic() - reference, now_iso(), {
                "last_running_at": last_running_at,
                "last_matches": last_matches,
                "deletion": deletion,
            }
        time.sleep(PROBE_INTERVAL_S)
    return None, None, {
        "last_running_at": last_running_at,
        "last_matches": last_matches,
        "deletion": deletion,
    }


def names_for(mode: str, profile: str) -> tuple[str, str]:
    prefix = "p10-final-e2e" if mode == "e2e" else "p10-final-evict"
    if profile != "default":
        prefix = f"p10-{profile}-{mode}"
    return prefix, prefix + "-wl"


def run_id_prefix(mode: str, profile: str) -> str:
    return f"{CAMPAIGN_ID}-{mode}-" if profile == "default" else f"{CAMPAIGN_ID}-{mode}-{profile}-"


def run_trial(mode: str, rep: int, artifact_ref: str, profile="default") -> dict:
    digest = digest_from_ref(artifact_ref)
    ata_name, workload_name = names_for(mode, profile)
    experiment_id = "E1-full-chain-strong" if mode == "e2e" else "E2-dedicated-eviction"
    if profile != "default":
        experiment_id += f"-{profile}"
    trial = {
        "campaign_id": CAMPAIGN_ID,
        "experiment_id": experiment_id,
        "run_id": f"{run_id_prefix(mode, profile)}{rep}",
        "rep": rep,
        "termination_profile": profile,
        "termination_grace_period_configured_s": TERMINATION_PROFILES[profile]["grace"],
        "workload_command": TERMINATION_PROFILES[profile]["command"],
        "artifact_ref": artifact_ref,
        "artifact_digest": digest,
        "target_digest": digest,
        "tau": "5s",
        "worker_count": 1,
        "probe_interval_s": PROBE_INTERVAL_S,
        "stable_zero_required_s": STABLE_ZERO_S,
        "started_at": now_iso(),
    }
    subject_enc = urllib.parse.quote(artifact_ref, safe="")
    runtime_result = {}
    runtime_stop = threading.Event()
    runtime_thread = None
    try:
        prepare_trial(ata_name, workload_name, artifact_ref, profile)
        # Defense in depth beyond prepare_trial's wait_for_no_stale_terminating:
        # exclude any Pod that already has deletionTimestamp set, so a straggler
        # from a previous trial can never enter this trial's baseline.
        before_pods = [p for p in list_pods(workload_name) if is_fresh_running(p, digest)]
        nodes = sorted({p["spec"].get("nodeName") for p in before_pods if p["spec"].get("nodeName")})
        trial["workload_nodes"] = nodes
        trial["pod_termination_grace_period_s_before"] = sorted(
            {p["spec"].get("terminationGracePeriodSeconds") for p in before_pods}, key=str)
        before = [pod_summary(p) for p in before_pods]
        trial["all_matching_pods_before"] = before
        trial["revoked_digest_running_count_before"] = len(before)
        trial["revoked_digest_running_before"] = len(before) > 0
        trial["pod_uid_before"] = sorted(p["uid"] for p in before)
        if len(before) != 2:
            raise RuntimeError(f"expected two fresh Running Pods before revocation, got {len(before)}")

        t0 = now_iso()
        t0_mono = time.monotonic()
        revoke_resp = http_post_local(f"/admin/revoke/{subject_enc}")
        expected_version = revoke_resp["statement"]["version"]
        trial["t0"] = t0
        trial["t_pub"] = revoke_resp["statement"]["issued_at"]
        trial["server_committed_at"] = revoke_resp.get("server_committed_at")
        trial["revoke_statement"] = revoke_resp["statement"]

        runtime_thread = threading.Thread(
            target=runtime_watcher, args=(nodes, workload_name, runtime_result, runtime_stop), daemon=True)
        runtime_thread.start()

        prober_result = {}
        stop_event = threading.Event()
        prober_thread = threading.Thread(target=prober, args=(subject_enc, expected_version, prober_result, stop_event))
        prober_thread.start()
        prober_thread.join(timeout=45)
        stop_event.set()
        trial["t_available"] = prober_result.get("first_successful_retrieval_at")

        _, detected_at, detected_obj = poll_until(
            lambda: (lambda obj: obj if obj and obj.get("status", {}).get("trustState") == "REVOKED" else None)(
                get_json("artifacttrustassessment", ata_name)
            ),
            timeout=75,
            since=t0_mono,
        )
        if detected_obj is None:
            raise RuntimeError("ATA never reached REVOKED")
        status = detected_obj.get("status", {}) or {}
        last_transition = status.get("lastTransition") or {}
        trial["t_observed"] = source_timestamp(detected_obj)
        trial["t_state"] = last_transition.get("timestamp")
        trial["t_decision"] = last_transition.get("timestamp")
        trial["state_decision_atomic"] = True
        trial["atomic_timepoint_note"] = "t_state and t_decision are the same controller status transition"
        trial["t_external_poll_observed_revoked"] = detected_at
        trial["enforcement_action_observed"] = status.get("currentEnforcementAction")
        trial["t_original_pod_delete_request"] = None
        trial["unobservable_timestamps"] = {
            "t_original_pod_delete_request": "operator does not expose the Eviction API request timestamp"
        }

        before_uids = set(trial["pod_uid_before"])
        _, gone_at, gone_digest_context = wait_for_original_pods_gone(workload_name, digest, before_uids, timeout=75, since=t0_mono)
        trial["t_original_pod_gone"] = gone_at
        deletion = gone_digest_context.get("deletion", {})
        trial["original_pod_deletion"] = deletion
        trial["deletion_grace_period_s_observed"] = sorted(
            {d.get("deletion_grace_period_s") for d in deletion.values()}, key=str)
        requests = [
            parse_iso(d["deletion_timestamp"]) - timedelta(seconds=d["deletion_grace_period_s"])
            for d in deletion.values() if d.get("deletion_grace_period_s") is not None
        ]
        if requests:
            # deletionTimestamp is set to (request time + grace period) by the API server.
            trial["t_original_pod_delete_request"] = min(requests).isoformat()
            trial["t_original_pod_delete_request_basis"] = (
                "min over original Pods of metadata.deletionTimestamp - deletionGracePeriodSeconds "
                "(API-server time, 1 s resolution)")
            trial["unobservable_timestamps"] = {}
        elif gone_at:
            trial["unobservable_timestamps"] = {
                "t_original_pod_delete_request": "original Pods left the API before any poll observed a "
                                                 "deletionTimestamp (no observable terminating phase)"
            }

        absence = wait_for_digest_absence(
            workload_name,
            digest,
            timeout=90,
            last_running_at=gone_digest_context.get("last_running_at"),
            last_matches=gone_digest_context.get("last_matches"),
        )
        if absence is None:
            after = running_pods_using_digest(workload_name, digest)
            trial["all_matching_pods_after"] = after
            trial["revoked_digest_running_count_after"] = len(after)
            trial["revoked_digest_running_after"] = len(after) > 0
            raise RuntimeError("revoked digest still appeared in Running pods after timeout")
        trial.update(absence)
        trial["t_effective"] = trial["t_no_revoked_digest_running"]
        trial["t_effective_basis"] = "zero_running_pods_with_revoked_digest"
        trial["effective_postcondition"] = "zero_running_pods_with_revoked_digest"
        trial["revoked_digest_running_count_after"] = 0
        trial["revoked_digest_running_after"] = False
        trial["pod_uid_after"] = []

        runtime_thread.join(timeout=90)
        trial.update(runtime_result)
        if "t_no_runtime_container_running" not in runtime_result:
            raise RuntimeError("runtime check did not confirm container stop: "
                               + runtime_result.get("runtime_watch_error", "timeout"))

        t_event = parse_iso(trial["t0"])
        t_pub = parse_iso(trial["t_pub"])
        t_avail = parse_iso(trial["t_available"])
        t_obs = parse_iso(trial["t_observed"])
        t_state = parse_iso(trial["t_state"])
        t_eff = parse_iso(trial["t_effective"])
        if t_event and t_pub:
            trial["delta_t0_to_pub_s"] = (t_pub - t_event).total_seconds()
        if t_pub and t_avail:
            trial["delta_pub_to_available_s"] = (t_avail - t_pub).total_seconds()
        if t_avail and t_obs:
            trial["delta_available_to_observed_s"] = (t_obs - t_avail).total_seconds()
        if t_obs and t_state:
            trial["delta_observed_to_state_s"] = (t_state - t_obs).total_seconds()
        if t_state and t_eff:
            trial["delta_state_to_effective_s"] = (t_eff - t_state).total_seconds()
        if t_event and t_eff:
            trial["delta_t0_to_effective_s"] = (t_eff - t_event).total_seconds()
        t_del = parse_iso(trial.get("t_original_pod_delete_request"))
        t_gone = parse_iso(trial.get("t_original_pod_gone"))
        t_rt_stop = parse_iso(trial.get("t_first_no_runtime_container_running"))
        if t_state and t_del:
            trial["delta_state_to_delete_request_s"] = (t_del - t_state).total_seconds()
        if t_del and t_gone:
            trial["delta_delete_request_to_pod_gone_s"] = (t_gone - t_del).total_seconds()
        if t_gone and t_eff:
            trial["delta_pod_gone_to_effective_s"] = (t_eff - t_gone).total_seconds()
        if t_state and t_rt_stop:
            trial["delta_state_to_runtime_stop_s"] = (t_rt_stop - t_state).total_seconds()
        if t_event and t_rt_stop:
            trial["delta_t0_to_runtime_stop_s"] = (t_rt_stop - t_event).total_seconds()
        trial["status"] = "ok"
    except Exception as exc:
        trial["status"] = "error"
        trial["error"] = str(exc)
    finally:
        runtime_stop.set()
        try:
            http_post_local(f"/admin/restore/{subject_enc}")
            run(["scale", "deployment", workload_name, "-n", NAMESPACE, "--replicas=2"], check=False)
        except Exception:
            pass
    trial["finished_at"] = now_iso()
    return trial


def completed_reps(out_path: pathlib.Path, mode: str, profile="default") -> set[int]:
    done = set()
    prefix = run_id_prefix(mode, profile)
    for rec in load_existing(out_path):
        if (rec.get("campaign_id") == CAMPAIGN_ID and rec.get("status") == "ok"
                and rec.get("run_id", "").startswith(prefix)
                and rec.get("termination_profile", "default") == profile):
            done.add(int(rec.get("rep")))
    return done


def load_existing(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for lineno, line in enumerate(path.read_text().splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid existing result at {path}:{lineno}") from exc
    return rows


def main() -> int:
    global CAMPAIGN_ID
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["e2e", "eviction"], required=True)
    parser.add_argument("--n", type=int, default=30)
    parser.add_argument("--artifact-ref", default=TARGET_REF)
    parser.add_argument("--out", default=None)
    parser.add_argument("--termination-profile", choices=sorted(TERMINATION_PROFILES), default="default")
    parser.add_argument("--campaign-id", default=CAMPAIGN_ID)
    args = parser.parse_args()

    CAMPAIGN_ID = args.campaign_id
    profile = args.termination_profile
    suffix = "" if profile == "default" else f"_{profile}"
    if args.out:
        out_path = pathlib.Path(args.out)
        if not out_path.is_absolute():
            out_path = BASE / args.out
    elif args.mode == "e2e":
        out_path = PHASE10_OUT / f"e2e_trials_{CAMPAIGN_ID}{suffix}.jsonl"
    else:
        out_path = ENFORCEMENT_OUT / f"eviction_trials_{CAMPAIGN_ID}{suffix}.jsonl"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    done = completed_reps(out_path, args.mode, profile)
    pf = port_forward()
    failures = 0
    try:
        for rep in range(args.n):
            if rep in done:
                print(f"[{args.mode}/{profile}] skipping completed rep={rep}", file=sys.stderr)
                continue
            print(f"[{args.mode}/{profile}] rep={rep + 1}/{args.n}", file=sys.stderr)
            trial = run_trial(args.mode, rep, args.artifact_ref, profile)
            print(f"  -> {trial.get('status')} {trial.get('error', '')} "
                  f"state->eff={trial.get('delta_state_to_effective_s')} "
                  f"del->gone={trial.get('delta_delete_request_to_pod_gone_s')} "
                  f"state->runtime_stop={trial.get('delta_state_to_runtime_stop_s')}", file=sys.stderr)
            if trial.get("status") != "ok":
                failures += 1
            with out_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(trial) + "\n")
    finally:
        # Another profile's assessment on the same artifact would also be revoked
        # at t0 and evict its own workload concurrently, so remove this run's objects.
        ata_name, workload_name = names_for(args.mode, profile)
        delete_ignore(["delete", "artifacttrustassessment", ata_name, "-n", NAMESPACE])
        delete_ignore(["delete", "deployment", workload_name, "-n", NAMESPACE])
        pf.terminate()
        try:
            pf.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pf.kill()
    print(f"done. results written to {out_path}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
