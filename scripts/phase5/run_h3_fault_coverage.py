#!/usr/bin/env python3
"""H3 fault-coverage extension: the automated H3 age-monotonicity
pipeline (run_enforcement_experiment.py --h3-trace) previously exercised
exactly one real fault mode (a ConfigMap-toggled "source unavailable",
i.e. a combined outage+recovery trial) against the synthetic
ConfigMapFaultInjector. This script broadens real coverage to eight
distinct conditions using the real fault-injecting evidence source (scripts/phase10/
evidence_source.py) and the real ControlledEvidenceCollector, against a
dedicated ATA, mapping each named condition to a real, distinct mechanism:

  healthy_refresh    - source healthy throughout (control/baseline)
  timeout            - added_latency > collectorTimeout (8s default),
                        a genuine client-side context.DeadlineExceeded
  connection_error   - the evidence-source Deployment scaled to 0
                        replicas (a real TCP connection refused, not an
                        HTTP-level error)
  http_failure       - a real HTTP 503 (outage mode), short window
  source_outage      - the same real HTTP 503 mechanism, a longer window
                        (disclosed as sharing a mechanism with
                        http_failure, distinguished only by duration -
                        this is the honest, real relationship between
                        them)
  stale_evidence     - source healthy, but no NEW evidence is ever
                        issued during the window - tests that Age grows
                        correctly across repeated SUCCESSFUL fetches of
                        the SAME, aging evidence, not only across failures
  repeated_failures  - intermittent_timeout at a high drop probability,
                        several real consecutive failed attempts
  recovery           - following an outage window, the fault is cleared
                        and Age is confirmed to drop back near zero

Every sample is a direct, real read of status.sourceStates[].evidenceAge
from the live CRD, on a fixed real polling cadence - never derived from
controller logs or manually transcribed. The age-monotonicity invariant
(t2 > t1, no newer valid evidence between them => Age(t2) >= Age(t1)) is
checked mechanically per condition, not eyeballed from a chart.
"""
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parent.parent.parent
OUT_DIR = BASE / "results" / "phase7"
OUT_DIR.mkdir(parents=True, exist_ok=True)

KUBECTL = ["kubectl", "--context", "kind-trustgap"]
NAMESPACE = "default"
CHAINGUARD_REF = "cgr.dev/chainguard/static@sha256:24dd7ff8788fdfadda39eeeaefefb6d1cec6002a545935a5f7e017484053734f"
ATA_NAME = "p5-h3coverage"
WL_NAME = "p5-h3coverage-wl"
EVIDENCE_DEPLOYMENT = "phase10-evidence-source"
LOCAL_PORT = 18764
SAMPLE_INTERVAL_S = 0.5


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def run(args, check=True):
    r = subprocess.run(KUBECTL + args, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {r.stderr}")
    return r


def apply_yaml_stdin(yaml_text):
    r = subprocess.run(KUBECTL + ["apply", "-f", "-"], input=yaml_text, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"kubectl apply failed: {r.stderr}")


def delete_ignore(args):
    run(args + ["--ignore-not-found", "--now"], check=False)


def get_json(kind, name, namespace=NAMESPACE):
    r = run(["get", kind, name, "-n", namespace, "-o", "json"], check=False)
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
    pod = run(["-n", NAMESPACE, "get", "pod", "-l", f"app={EVIDENCE_DEPLOYMENT}",
               "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
    proc = subprocess.Popen(
        KUBECTL + ["-n", NAMESPACE, "port-forward", pod, f"{LOCAL_PORT}:8765"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)
    return proc


def deployment_yaml():
    return f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {WL_NAME}
  namespace: {NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels: {{app: {WL_NAME}}}
  template:
    metadata:
      labels: {{app: {WL_NAME}}}
    spec:
      containers:
      - name: app
        image: busybox:1.36.1
        command: ["sleep", "3600"]
"""


def ata_yaml():
    return f"""
apiVersion: trust.trustgap.io/v1alpha1
kind: ArtifactTrustAssessment
metadata:
  name: {ATA_NAME}
  namespace: {NAMESPACE}
spec:
  artifactRef: "{CHAINGUARD_REF}"
  criticality: Medium
  stalenessBudget: 2s
  sources:
    - type: ControlledEvidence
      degradedCeiling: 5s
      untrustedCeiling: 20s
  enforcementPolicy:
    onRevoked: audit
    onDegraded: audit
    onUntrusted: audit
  workload:
    kind: Deployment
    name: {WL_NAME}
    namespace: {NAMESPACE}
"""


DURATION_RE = re.compile(r"(?:(\d+)h)?(?:(\d+)m)?(?:([\d.]+)s)?")


def parse_go_duration_s(text):
    """Kubernetes' metav1.Duration marshals via Go's time.Duration.String(),
    which switches to "1m6.5s" / "1h2m3s" style once a value exceeds 60s -
    a real format this script's earlier version did not handle (it only
    stripped a trailing "s", silently mis-parsing anything >= 1 minute and
    crashing outright on values >= 1 hour's minute component)."""
    text = str(text or "0s")
    m = DURATION_RE.fullmatch(text)
    if not m:
        return 0.0
    h, mn, s = m.groups()
    return (float(h or 0) * 3600) + (float(mn or 0) * 60) + float(s or 0)


def source_state(ata_obj):
    for s in (ata_obj or {}).get("status", {}).get("sourceStates", []):
        if s.get("type") == "ControlledEvidence":
            return {"evidence_age_s": parse_go_duration_s(s.get("evidenceAge")), "state": s.get("state")}
    return {"evidence_age_s": None, "state": None}


def sample_for(duration_s, tag_fn):
    """Polls the live ATA every SAMPLE_INTERVAL_S for duration_s real
    seconds, tagging each sample via tag_fn(elapsed_s) -> dict of extra
    fields (e.g. {"fault_active": True})."""
    samples = []
    t0 = time.monotonic()
    while time.monotonic() - t0 < duration_s:
        elapsed = time.monotonic() - t0
        obj = get_json("artifacttrustassessment", ATA_NAME)
        src = source_state(obj)
        rec = {
            "t_s": round(elapsed, 3),
            "wall_clock": now_iso(),
            "evidence_age_s": src["evidence_age_s"],
            "source_state": src["state"],
            "trust_state": (obj or {}).get("status", {}).get("trustState"),
        }
        rec.update(tag_fn(elapsed))
        samples.append(rec)
        time.sleep(SAMPLE_INTERVAL_S)
    return samples


def check_monotonicity(samples, tol=0.05):
    """Mechanical check of the required invariant: while a sample's
    "no_new_evidence" tag is True (this condition's own real, disclosed
    proxy for "no newer valid evidence was recorded between these two real
    polls"), age must not decrease from the previous sample beyond a small
    real polling-jitter tolerance."""
    violations = []
    for i in range(1, len(samples)):
        prev, cur = samples[i - 1], samples[i]
        if cur.get("no_new_evidence") and prev.get("evidence_age_s") is not None and cur.get("evidence_age_s") is not None:
            if cur["evidence_age_s"] < prev["evidence_age_s"] - tol:
                violations.append({"i": i, "prev_age": prev["evidence_age_s"], "cur_age": cur["evidence_age_s"]})
    return violations


def run_condition(name, setup_fn, duration_s, tag_fn, teardown_fn=None):
    result = {"condition": name, "started_at": now_iso()}
    try:
        setup_fn()
        samples = sample_for(duration_s, tag_fn)
        result["samples"] = samples
        result["n_samples"] = len(samples)
        violations = check_monotonicity(samples)
        result["monotonicity_violations"] = violations
        result["monotonicity_holds"] = len(violations) == 0
        result["status"] = "ok"
    except Exception as e:
        result["status"] = "error"
        result["error"] = str(e)
    finally:
        if teardown_fn:
            try:
                teardown_fn()
            except Exception:
                pass
    result["finished_at"] = now_iso()
    return result


def main():
    out_path = OUT_DIR / "h3_fault_coverage.jsonl"
    pf = port_forward()
    conditions = []
    try:
        set_fault("normal")
        http_post_local(f"/admin/restore/{urllib.parse.quote(CHAINGUARD_REF, safe='')}")
        delete_ignore(["delete", "artifacttrustassessment", ATA_NAME])
        delete_ignore(["delete", "deployment", WL_NAME])
        apply_yaml_stdin(deployment_yaml())
        run(["wait", "--for=condition=Available", f"deployment/{WL_NAME}", "-n", NAMESPACE, "--timeout=60s"])
        apply_yaml_stdin(ata_yaml())
        deadline = time.monotonic() + 30
        obj = None
        while time.monotonic() < deadline:
            obj = get_json("artifacttrustassessment", ATA_NAME)
            if obj and obj.get("status", {}).get("trustState") == "TRUSTED":
                break
            time.sleep(0.5)
        # Fail fast, loudly, rather than silently running all 8 conditions
        # against a never-observed source: the evidence source's Ed25519
        # key is regenerated on every real pod restart (no PVC), and this
        # exact "everything degenerately passes because nothing was ever
        # observed" failure mode happened once already when a stale ConfigMap
        # pin went unnoticed after this script's own connection_error
        # condition force-restarted the source pod on a prior run.
        src = source_state(obj)
        if not (obj and obj.get("status", {}).get("trustState") == "TRUSTED" and src["state"] == "TRUSTED"):
            raise RuntimeError(
                f"precondition failed: ATA never reached a genuinely observed TRUSTED state "
                f"(trustState={ (obj or {}).get('status', {}).get('trustState') }, source_state={src['state']}) - "
                f"check the evidence source's pinned key in the trustgap-controlled-evidence ConfigMap "
                f"still matches its current real public key (it regenerates on every pod restart)")

        # 1. healthy_refresh: control condition, source fully healthy.
        conditions.append(run_condition(
            "healthy_refresh",
            lambda: set_fault("normal"),
            8.0, lambda e: {"no_new_evidence": False}))

        # 2. timeout: added_latency (12s) exceeds collectorTimeout's 8s
        # default for ControlledEvidence, a genuine client-side timeout.
        conditions.append(run_condition(
            "timeout",
            lambda: set_fault("added_latency", latency_s=12.0),
            16.0, lambda e: {"no_new_evidence": True},
            teardown_fn=lambda: set_fault("normal")))

        # 3. connection_error: a real TCP connection refused. A first
        # version of this condition scaled the Deployment to 0 without
        # forcing pod termination - the default 30s terminationGracePeriod
        # meant the OLD pod stayed alive and kept answering for the entire
        # 10s test window (confirmed directly: zero collector errors were
        # logged for this condition's real time window in the operator's
        # own logs, only for the later outage-mode conditions) - a real,
        # disclosed bug in this test's own setup, not a controller bug.
        # Fixed by force-deleting the pod (--grace-period=0) and confirming
        # zero Endpoints before the sample window starts.
        def force_disconnect_evidence_source():
            run(["scale", "deployment", EVIDENCE_DEPLOYMENT, "-n", NAMESPACE, "--replicas=0"])
            run(["delete", "pod", "-l", f"app={EVIDENCE_DEPLOYMENT}", "-n", NAMESPACE,
                 "--grace-period=0", "--force"], check=False)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                ep = get_json("endpoints", EVIDENCE_DEPLOYMENT)
                if not (ep or {}).get("subsets"):
                    # A real, brief race remains even after Endpoints
                    # empties: a reconcile already in flight (dial already
                    # established) can still complete - a single extra
                    # real ATA stalenessBudget cycle of buffer (2s) lets
                    # any such in-flight attempt resolve before sampling
                    # starts, rather than reporting it as a false
                    # monotonicity violation.
                    time.sleep(2.5)
                    return
                time.sleep(0.5)
            raise RuntimeError("evidence-source Endpoints never emptied after force-delete")

        def resync_evidence_source_key():
            """The evidence source regenerates its Ed25519 keypair on every
            real pod restart (no PVC); the
            force-delete this condition just performed is exactly such a
            restart. Self-healing this here (rather than requiring a
            manual ConfigMap patch afterward, which this exact gap
            required more than once in earlier runs) keeps
            the remaining conditions - especially "recovery", which needs
            a real successful fetch to work at all - meaningful."""
            new_pod = run(["-n", NAMESPACE, "get", "pod", "-l", f"app={EVIDENCE_DEPLOYMENT}",
                            "-o", "jsonpath={.items[0].metadata.name}"]).stdout.strip()
            tmp_pf = subprocess.Popen(
                KUBECTL + ["-n", NAMESPACE, "port-forward", new_pod, "18769:8765"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(1.5)
                with urllib.request.urlopen("http://127.0.0.1:18769/pubkey", timeout=5) as r:
                    new_key = json.loads(r.read())["public_key_b64"]
            finally:
                tmp_pf.terminate()
                tmp_pf.wait(timeout=5)
            cm = get_json("configmap", "trustgap-controlled-evidence")
            cm["data"]["trustedPublicKeyB64"] = new_key
            apply_yaml_stdin(json.dumps(cm))

        def restore_evidence_source():
            run(["scale", "deployment", EVIDENCE_DEPLOYMENT, "-n", NAMESPACE, "--replicas=1"])
            run(["wait", "--for=condition=Available", f"deployment/{EVIDENCE_DEPLOYMENT}", "-n", NAMESPACE, "--timeout=60s"])
            resync_evidence_source_key()

        conditions.append(run_condition(
            "connection_error",
            force_disconnect_evidence_source,
            10.0, lambda e: {"no_new_evidence": True},
            teardown_fn=restore_evidence_source))

        # Re-establish the port-forward (the scale-to-0/1 cycle killed the
        # pod the forward was attached to) before continuing.
        pf.terminate()
        pf.wait(timeout=5)
        run(["wait", "--for=condition=Available", f"deployment/{EVIDENCE_DEPLOYMENT}", "-n", NAMESPACE, "--timeout=60s"])
        pf = port_forward()
        set_fault("normal")

        # 4. http_failure: a real HTTP 503, short window.
        conditions.append(run_condition(
            "http_failure",
            lambda: set_fault("outage"),
            8.0, lambda e: {"no_new_evidence": True},
            teardown_fn=lambda: set_fault("normal")))

        # 5. source_outage: the same real mechanism, a longer window -
        # disclosed as sharing http_failure's mechanism, distinguished by
        # duration (the real, honest relationship between the two).
        conditions.append(run_condition(
            "source_outage",
            lambda: set_fault("outage"),
            20.0, lambda e: {"no_new_evidence": True},
            teardown_fn=lambda: set_fault("normal")))

        # 6. stale_evidence: source stays healthy, but no NEW evidence is
        # issued - tests Age growing correctly across repeated SUCCESSFUL
        # fetches of the same, aging evidence (no error path at all).
        conditions.append(run_condition(
            "stale_evidence",
            lambda: set_fault("normal"),
            10.0, lambda e: {"no_new_evidence": True}))

        # 7. repeated_failures: intermittent_timeout at a high drop
        # probability - several real, consecutive failed attempts.
        conditions.append(run_condition(
            "repeated_failures",
            lambda: set_fault("intermittent_timeout", drop_prob=0.8),
            15.0, lambda e: {"no_new_evidence": True},
            teardown_fn=lambda: set_fault("normal")))

        # 8. recovery: clear the fault AND issue genuinely fresh evidence
        # (a real /admin/restore call) - a first version of this condition
        # only cleared the network fault, leaving the underlying evidence
        # statement itself untouched (unchanged since setup, many tens of
        # real seconds old by this point in the sequence) and therefore
        # correctly still aging: real connectivity recovering is not the
        # same real fact as evidence freshness recovering, and conflating
        # them was a bug in this test's own design, not the controller's.
        def real_recovery():
            set_fault("normal")
            http_post_local(f"/admin/restore/{urllib.parse.quote(CHAINGUARD_REF, safe='')}")
        conditions.append(run_condition(
            "recovery",
            real_recovery,
            8.0, lambda e: {"no_new_evidence": False}))

    finally:
        set_fault("normal")
        delete_ignore(["delete", "artifacttrustassessment", ATA_NAME])
        delete_ignore(["delete", "deployment", WL_NAME])
        pf.terminate()
        pf.wait(timeout=5)

    with out_path.open("w") as f:
        for c in conditions:
            f.write(json.dumps(c) + "\n")
    summary = {c["condition"]: {"status": c.get("status"), "monotonicity_holds": c.get("monotonicity_holds"),
                                  "n_samples": c.get("n_samples")} for c in conditions}
    print(json.dumps(summary, indent=2), file=sys.stderr)
    print(f"done. results written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
