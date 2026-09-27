#!/usr/bin/env python3
"""End-to-end TRG trace experiment (paper Section "End-to-end validation"):
the first genuine, single-process, single-event end-to-end TRG trace this
project has run. Unlike every other live experiment in this repository, the
SAME real event (a POST to the controlled evidence source's /admin/revoke
endpoint) is both t0 and the fact the operator's ControlledEvidenceCollector
independently, cryptographically verifies on its own next real network
fetch - there is no retrospective dataset on one side and a synthetic
ConfigMap trigger on the other.

Run in a single continuous process (not a manual multi-step command
sequence) specifically because an earlier manual attempt
measured a spurious "50s" detection latency that was actually the real
wall-clock gap between two separate, manually-issued shell commands, not
system behavior - the controller's own event log timestamp showed the real
figure was ~2.5s. This script exists so that mistake cannot recur: t0 is
captured and polling begins within the same Python process, no manual step
in between.

Full-chain mode merges in the propagation instrumentation of
run_propagation_experiment.py (a
dedicated prober thread independent of the operator's own collector, plus
the evidence source's real server_committed_at) so a single trial now
traces every real timestamp the TRG model names EXCEPT t_observed/
t_state/t_decision, which this reference implementation determines and
writes atomically within one Reconcile call (composite-state computation
and enforcement-policy decision are consecutive, in-memory, no-I/O steps -
see artifacttrustassessment_controller.go's Reconcile) and are therefore
not independently observable without an instrument (a Kubernetes Event
round-trip) whose own latency would exceed and distort the sub-microsecond
gap it claims to measure. We report that real architectural fact plainly
rather than manufacture an artificial separation: t_state and t_decision
are read as ONE point, status.lastTransition.timestamp - the operator's own
real, server-side `now` for that Reconcile, not merely "when did our own
poll first observe it" (which would additionally include this script's own
polling-interval error on top of the real internal timestamp)."""
import json
import pathlib
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parent.parent.parent
OUT_DIR = BASE / "results" / "phase10"
OUT_DIR.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
EVIDENCE_SERVICE = "phase10-evidence-source.default.svc.cluster.local:8765"
ATA_NAME = "p10-e2e"
WL_NAME = "p10-e2e-wl"


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def parse_iso(s):
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run(args, check=True):
    r = subprocess.run(KUBECTL + args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {r.stderr}")
    return r


def get_json(kind, name):
    r = run(["get", kind, name, "-n", NAMESPACE, "-o", "json"], check=False)
    if r.returncode != 0:
        return None
    return json.loads(r.stdout)


def port_forward_evidence_service():
    """A real port-forward to the in-cluster evidence Service, so this
    script (running outside the cluster) can issue the real revoke/restore
    HTTP calls directly - the operator's own collector reaches the same
    Service via real in-cluster DNS, a separate, real network path this
    script does not need to share to still trigger the same real event."""
    svc_pod = run(["-n", NAMESPACE, "get", "pod", "-l", "app=phase10-evidence-source",
                    "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", NAMESPACE, "port-forward", svc_pod, "18765:8765"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    return proc


def http_post_local(path):
    req = urllib.request.Request(f"http://127.0.0.1:18765{path}", method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def http_get_local(path, timeout=3):
    with urllib.request.urlopen(f"http://127.0.0.1:18765{path}", timeout=timeout) as r:
        return json.loads(r.read())


def prober(subject_enc, expected_version, result, stop_event):
    """Same design as run_propagation_experiment.py's prober: polls
    GET /evidence in a tight loop, independent of the operator's own
    collector, recording the real wall-clock moment of first successful
    retrieval - this is t_available, measured directly rather than assumed
    equal to t_observed."""
    while not stop_event.is_set():
        try:
            resp = http_get_local(f"/evidence/{subject_enc}", timeout=3)
            if resp["statement"]["version"] >= expected_version:
                result["first_successful_retrieval_at"] = now_iso()
                return
        except Exception:
            pass
        time.sleep(0.02)


def poll_until(predicate, timeout, interval=0.25, since=None):
    start = time.monotonic()
    reference = since if since is not None else start
    while time.monotonic() - start < timeout:
        val = predicate()
        if val:
            return time.monotonic() - reference, val
        time.sleep(interval)
    return None, None


def measure_replicas():
    dep = get_json("deployment", WL_NAME)
    if not dep:
        return {"ready": None}
    return {"ready": dep.get("status", {}).get("readyReplicas", 0)}


def run_trial(rep):
    trial = {"rep": rep, "started_at": now_iso(), "artifact_ref": CHAINGUARD_REF}
    try:
        subject_enc = urllib.parse.quote(CHAINGUARD_REF, safe="")

        # Ensure a clean starting state (restore, in case a prior trial or
        # manual test left the subject revoked), then wait for the
        # workload's replicas to have genuinely recovered from any earlier
        # eviction before measuring this trial's own "nominal" baseline -
        # otherwise a trial started mid-recovery would corrupt it.
        http_post_local(f"/admin/restore/{subject_enc}")
        elapsed_trusted, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", ATA_NAME) or {}).get("status", {}).get("trustState") == "TRUSTED",
            timeout=30)
        trial["time_to_initial_trusted_s"] = elapsed_trusted  # meaningful for rep 0; near-zero on later reps since restore already re-triggers it
        poll_until(lambda: (lambda r: r["ready"] == 2)(measure_replicas()), timeout=30)
        nominal = measure_replicas()
        trial["nominal_replicas"] = nominal

        # t0: the real, single event. Captured and polled within this same
        # process - no manual step, no separate shell invocation, in between.
        t0_iso = now_iso()
        t0 = time.monotonic()
        revoke_resp = http_post_local(f"/admin/revoke/{subject_enc}")
        trial["revoke_statement"] = revoke_resp["statement"]
        trial["event_created_at"] = t0_iso
        trial["published_at"] = revoke_resp["statement"]["issued_at"]
        trial["server_committed_at"] = revoke_resp.get("server_committed_at")

        # t_available: measured by a dedicated prober thread, independent of
        # the operator's own collector (same design as
        # run_propagation_experiment.py).
        prober_result = {}
        stop_event = threading.Event()
        prober_thread = threading.Thread(
            target=prober, args=(subject_enc, revoke_resp["statement"]["version"], prober_result, stop_event))
        prober_thread.start()
        prober_thread.join(timeout=45)
        stop_event.set()
        trial["first_successful_retrieval_at"] = prober_result.get("first_successful_retrieval_at")

        elapsed_detect, _ = poll_until(
            lambda: (get_json("artifacttrustassessment", ATA_NAME) or {}).get("status", {}).get("trustState") == "REVOKED",
            timeout=60, since=t0)
        trial["delta_t0_to_detected_s"] = elapsed_detect
        # t_state/t_decision: read directly from the operator's own real,
        # server-side Reconcile `now` (status.lastTransition.timestamp), not
        # merely "when our own poll first observed REVOKED" - the latter
        # would add this script's own 0.25s polling-interval error on top of
        # the real internal decision timestamp.
        ata_after_detect = get_json("artifacttrustassessment", ATA_NAME) or {}
        last_transition = (ata_after_detect.get("status", {}) or {}).get("lastTransition") or {}
        trial["state_decision_at"] = last_transition.get("timestamp")

        elapsed_evict, _ = poll_until(
            lambda: (lambda r: r["ready"] is not None and r["ready"] < nominal["ready"])(measure_replicas()),
            timeout=60, since=t0)
        trial["delta_t0_to_real_eviction_postcondition_s"] = elapsed_evict
        trial["replicas_after"] = measure_replicas()

        # Derive the real, distinct intervals across the chain
        # t0 -> t_pub -> t_commit -> t_available -> [t_observed=t_state=t_decision] -> t_effective.
        t_event = parse_iso(trial["event_created_at"])
        t_pub = parse_iso(trial["published_at"])
        t_commit = parse_iso(trial["server_committed_at"])
        t_avail = parse_iso(trial["first_successful_retrieval_at"])
        t_state = parse_iso(trial["state_decision_at"])
        if t_event and t_pub:
            trial["delta_decision_to_publish_s"] = (t_pub - t_event).total_seconds()
        if t_pub and t_commit:
            trial["delta_publish_to_commit_s"] = (t_commit - t_pub).total_seconds()
        if t_commit and t_avail:
            trial["delta_prop_commit_to_available_s"] = (t_avail - t_commit).total_seconds()
        if t_avail and t_state:
            trial["delta_available_to_state_decision_s"] = (t_state - t_avail).total_seconds()
        if t_event and t_state:
            trial["delta_t0_to_state_decision_s"] = (t_state - t_event).total_seconds()
        if elapsed_evict is not None and trial.get("delta_t0_to_state_decision_s") is not None:
            # Both terms are "seconds since t0" (one from the monotonic
            # clock via poll_until, one derived from wall-clock timestamps
            # captured within milliseconds of the same t0) - subtracting
            # them keeps this interval on a single, consistent clock rather
            # than mixing monotonic and epoch time directly.
            trial["delta_state_decision_to_effective_s"] = elapsed_evict - trial["delta_t0_to_state_decision_s"]
        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
    trial["finished_at"] = now_iso()
    return trial


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", type=int, default=1)
    parser.add_argument("--out", type=str, default="e2e_trials.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    pf = port_forward_evidence_service()
    try:
        for rep in range(args.n):
            print(f"[phase10-e2e] rep={rep+1}/{args.n}", file=sys.stderr)
            trial = run_trial(rep)
            print(f"  -> {json.dumps(trial)}", file=sys.stderr)
            with out_path.open("a") as f:
                f.write(json.dumps(trial) + "\n")
    finally:
        pf.terminate()
        pf.wait(timeout=5)
    print(f"done. results written to {out_path}", file=sys.stderr)

    print(json.dumps(trial, indent=2))
    return trial


if __name__ == "__main__":
    main()
