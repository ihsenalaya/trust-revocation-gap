#!/usr/bin/env python3
"""A real, controlled propagation experiment (paper Section "A real,
controlled propagation experiment"). Every other external evidence-plane timing number in this paper comes from a real
but RETROSPECTIVE, UNCONTROLLED internet-scale dataset (Rekor
certificate-to-log integration, NVD/OSV/GHSA lag) - real data, but not a
controlled experiment with injected fault conditions. This script is that
controlled experiment, using the controlled
evidence source's real fault-injection modes (added_latency,
intermittent_timeout, outage/recovery) added specifically for this purpose.

For each trial, records five real timestamps:

    event_created_at   -> t0, captured client-side immediately before POST
    published_at        -> statement.issued_at, server-side signing time
    server_committed_at -> server-side, AFTER a real fsync of the append log
    first_successful_retrieval_at -> measured by a dedicated prober polling
                                      GET /evidence in a tight loop,
                                      independent of the operator's own
                                      collector
    controller_observed_at -> read from the live ArtifactTrustAssessment's
                              own status.sourceStates[].evidenceTimestamp
                              after the trial (the real Go collector's own
                              fetch time, per operator/internal/collector/
                              controlledevidence.go's `now := time.Now()`)

and derives the four real intervals between them. Never substitutes
Fulcio-style certificate lifetime for any of this (a credential-validity
window is not a propagation delay).
"""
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
ATA_NAME = "p10-e2e"
LOCAL_PORT = 18765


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


def http_get_local(path, timeout=3):
    with urllib.request.urlopen(f"http://127.0.0.1:{LOCAL_PORT}{path}", timeout=timeout) as r:
        return json.loads(r.read())


def http_post_local(path, timeout=5):
    req = urllib.request.Request(f"http://127.0.0.1:{LOCAL_PORT}{path}", method="POST", data=b"")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def set_fault(mode, latency_s=0.0, drop_prob=0.0):
    http_post_local(f"/admin/fault/{mode}?latency_s={latency_s}&drop_prob={drop_prob}")


def port_forward():
    pod = run(["-n", NAMESPACE, "get", "pod", "-l", "app=phase10-evidence-source",
               "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", NAMESPACE, "port-forward", pod, f"{LOCAL_PORT}:8765"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    return proc


def prober(subject_enc, expected_version, result, stop_event, recover_after_s=None):
    """Polls GET /evidence in a tight loop from the moment it is started
    (in its own thread, started immediately after the POST returns) until
    it observes expected_version, recording the real wall-clock moment of
    the first successful retrieval. If recover_after_s is set, clears the
    fault at that real elapsed time (the "recovery" condition) - a real
    action taken by the experiment, not a simulated one.
    """
    t_start = time.monotonic()
    cleared = False
    while not stop_event.is_set():
        if recover_after_s is not None and not cleared and (time.monotonic() - t_start) >= recover_after_s:
            try:
                set_fault("normal")
            except Exception:
                pass
            cleared = True
        try:
            # timeout=3s, not 1s: must safely exceed the largest real
            # injected latency this experiment uses (added_latency=1.5s) or
            # a slow-but-genuinely-successful response would be
            # misclassified as a failure - a real bug this script's own
            # first added_latency trial caught directly (first_successful_
            # retrieval_at stayed null for the full 45s window even though
            # the operator's own collector, with no such short timeout,
            # succeeded within ~1.5s of trying).
            resp = http_get_local(f"/evidence/{subject_enc}", timeout=3)
            if resp["statement"]["version"] >= expected_version:
                result["first_successful_retrieval_at"] = now_iso()
                result["first_successful_retrieval_attempts"] = result.get("_attempts", 0) + 1
                return
        except Exception:
            pass
        result["_attempts"] = result.get("_attempts", 0) + 1
        time.sleep(0.02)  # real 50Hz polling - fast enough to bound first-retrieval measurement error tightly


def run_trial(rep, condition):
    """condition in {'normal', 'added_latency', 'intermittent_timeout', 'outage', 'recovery'}."""
    subject = CHAINGUARD_REF
    subject_enc = urllib.parse.quote(subject, safe="")
    trial = {"rep": rep, "condition": condition, "started_at": now_iso()}
    try:
        set_fault("normal")
        http_post_local(f"/admin/restore/{subject_enc}")
        # Wait for the ATA to reach TRUSTED so the controller's own collector
        # state is clean before this trial's real event.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ata = get_json("artifacttrustassessment", ATA_NAME)
            if ata and ata.get("status", {}).get("trustState") == "TRUSTED":
                break
            time.sleep(0.5)

        if condition == "added_latency":
            set_fault("added_latency", latency_s=1.5)
        elif condition == "intermittent_timeout":
            set_fault("intermittent_timeout", drop_prob=0.5)
        elif condition in ("outage", "recovery"):
            set_fault("outage")

        result = {}
        stop_event = threading.Event()
        recover_after_s = 3.0 if condition == "recovery" else None
        # event_created_at: t0, captured immediately before the real POST -
        # the real decision-to-publish gap this experiment measures.
        t0_iso = now_iso()
        expected_version_holder = {}

        def do_revoke():
            resp = http_post_local(f"/admin/revoke/{subject_enc}")
            expected_version_holder["v"] = resp["statement"]["version"]
            trial["published_at"] = resp["statement"]["issued_at"]
            trial["server_committed_at"] = resp["server_committed_at"]

        revoke_thread = threading.Thread(target=do_revoke)
        revoke_thread.start()
        revoke_thread.join(timeout=10)
        if "v" not in expected_version_holder:
            raise RuntimeError("revoke POST did not complete within 10s")
        trial["event_created_at"] = t0_iso

        prober_thread = threading.Thread(
            target=prober, args=(subject_enc, expected_version_holder["v"], result, stop_event, recover_after_s))
        prober_thread.start()
        prober_thread.join(timeout=45)
        stop_event.set()
        trial["first_successful_retrieval_at"] = result.get("first_successful_retrieval_at")
        trial["first_successful_retrieval_probe_attempts"] = result.get("first_successful_retrieval_attempts", result.get("_attempts"))

        # controller_observed_at: read the real, live CRD status after
        # giving the controller a moment to catch up (it polls on its own
        # schedule, bounded by the ATA's stalenessBudget, independent of
        # this script).
        deadline = time.monotonic() + 30
        controller_observed_at = None
        while time.monotonic() < deadline:
            ata = get_json("artifacttrustassessment", ATA_NAME)
            if ata:
                for src in ata.get("status", {}).get("sourceStates", []):
                    if src.get("type") == "ControlledEvidence":
                        ts = src.get("evidenceTimestamp")
                        if ts and parse_iso(ts) >= parse_iso(trial["published_at"]):
                            controller_observed_at = ts
                            break
            if controller_observed_at:
                break
            time.sleep(0.5)
        trial["controller_observed_at"] = controller_observed_at

        set_fault("normal")  # always leave the source healthy for the next trial

        # Derive the four real intervals, only where all inputs are present.
        t_event = parse_iso(trial["event_created_at"])
        t_pub = parse_iso(trial["published_at"])
        t_commit = parse_iso(trial["server_committed_at"])
        t_avail = parse_iso(trial["first_successful_retrieval_at"])
        t_ctrl = parse_iso(trial["controller_observed_at"])
        if t_event and t_pub:
            trial["delta_decision_to_publish_s"] = (t_pub - t_event).total_seconds()
        if t_pub and t_commit:
            trial["delta_publish_to_commit_s"] = (t_commit - t_pub).total_seconds()
        if t_commit and t_avail:
            trial["delta_prop_commit_to_available_s"] = (t_avail - t_commit).total_seconds()
        if t_avail and t_ctrl:
            trial["delta_wait_available_to_observed_s"] = (t_ctrl - t_avail).total_seconds()
        if t_event and t_ctrl:
            trial["delta_total_event_to_observed_s"] = (t_ctrl - t_event).total_seconds()

        trial["status"] = "ok"
    except Exception as e:
        trial["status"] = "error"
        trial["error"] = str(e)
        try:
            set_fault("normal")
        except Exception:
            pass
    trial["finished_at"] = now_iso()
    return trial


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--n-normal", type=int, default=50)
    parser.add_argument("--n-fault", type=int, default=15)
    parser.add_argument("--out", type=str, default="propagation_trials.jsonl")
    args = parser.parse_args()

    out_path = OUT_DIR / args.out
    pf = port_forward()
    try:
        plan = (
            [("normal", i) for i in range(args.n_normal)]
            + [("added_latency", i) for i in range(args.n_fault)]
            + [("intermittent_timeout", i) for i in range(args.n_fault)]
            + [("outage", i) for i in range(args.n_fault)]
            + [("recovery", i) for i in range(args.n_fault)]
        )
        for idx, (condition, rep) in enumerate(plan):
            print(f"[phase10-propagation] {idx+1}/{len(plan)} condition={condition} rep={rep}", file=sys.stderr)
            trial = run_trial(rep, condition)
            print(f"  -> {trial.get('status')} total={trial.get('delta_total_event_to_observed_s')}", file=sys.stderr)
            with out_path.open("a") as f:
                f.write(json.dumps(trial) + "\n")
    finally:
        pf.terminate()
        pf.wait(timeout=5)
    print(f"done. results written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
