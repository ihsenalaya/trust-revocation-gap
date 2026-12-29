"""One live P5 arm. Only for the dedicated local kind target managed by the caller."""
import concurrent.futures
import gzip
import hashlib
import shutil
from datetime import datetime
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
import urllib.parse
import uuid

from . import p5, p5_source, p5_accounting

BASE = Path(__file__).resolve().parents[1]
LABEL = "trg.campaign/id"
TARGET = "kind-trg-suite-3b4e2d1"
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
ATA = "trust.trustgap.io/v1alpha1"
SOURCE_NAME = "trustgap-controlled-evidence"
APP = "trg.campaign/slot"
require = p5.require
stamp = p5_source.stamp


def utc_ns(iso):
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    require(dt.utcoffset() is not None, "UTC offset absent")
    return int(dt.timestamp()) * 1_000_000_000 + dt.microsecond * 1000


def manifests(ns, campaign, images, pair, strategy, port, public):
    """Build only namespaced objects, no deletion or mutation of existing objects."""
    require(len(images) == 12 and len({p5.REF.fullmatch(x)[1] for x in images
                                      if p5.REF.fullmatch(x)}) == 12, "expected 12 digests")
    labels = {LABEL: campaign}
    cfg = dict(apiVersion="v1", kind="ConfigMap",
               metadata=dict(name=SOURCE_NAME, namespace=ns, labels=labels),
               data=dict(baseURL=f"http://127.0.0.1:{port}", trustedPublicKeyB64=public))
    deps, atas = [], []
    for (slot, level), image in zip(p5.SLOTS.items(), images):
        selector = {**labels, APP: slot}
        meta = dict(name="p5-" + slot, namespace=ns, labels=selector)
        c = dict(name="target", image=image, imagePullPolicy="IfNotPresent",
                 command=["/bin/sh", "-c", "exec sleep 86400"],
                 resources=dict(requests=dict(cpu="5m", memory="4Mi"),
                                limits=dict(cpu="100m", memory="32Mi")),
                 securityContext=dict(allowPrivilegeEscalation=False,
                                      capabilities=dict(drop=["ALL"]),
                                      readOnlyRootFilesystem=True))
        pod = dict(serviceAccountName="workload", automountServiceAccountToken=False,
                   securityContext=dict(runAsNonRoot=True, runAsUser=65534,
                                        seccompProfile=dict(type="RuntimeDefault")),
                   terminationGracePeriodSeconds=1, containers=[c])
        spec = dict(replicas=1, selector=dict(matchLabels=selector),
                    template=dict(metadata=dict(labels=selector), spec=pod))
        deps.append(dict(apiVersion="apps/v1", kind="Deployment", metadata=meta, spec=spec))
        spec = p5.settings(pair["budget_cpm"], strategy, level)
        spec.update(artifactRef=image, workload=dict(kind="Deployment", name=meta["name"], namespace=ns))
        atas.append(dict(apiVersion=ATA, kind="ArtifactTrustAssessment", metadata=meta, spec=spec))
    return cfg, deps, atas


def metrics(data, strategy):
    ident = [e.split()[1] for e in data.splitlines() if e.startswith("process_start_time_seconds ")]
    require(len(ident) == 1 and float(ident[0]) > 0, "operator identity missing")
    skipped = None
    if any(line.startswith("trustgap_collector_calls_skipped_total{") and
           f'scheduling_strategy="{strategy}"' in line and 'source_type="ControlledEvidence"' in line
           for line in data.splitlines()):
        skipped = p5.counter(data, strategy, skipped=True)
    return dict(calls=p5.counter(data, strategy), skipped=skipped, process=ident[0])


def compact_pods(data):
    out = []
    for obj in listing(data):
        md, status = obj["metadata"], obj.get("status", {})
        states = status.get("containerStatuses", [])
        out.append(dict(uid=md["uid"], name=md["name"], namespace=md["namespace"],
                        campaign=md["labels"].get(LABEL), slot=md["labels"].get(APP),
                        node=obj["spec"].get("nodeName"), phase=status.get("phase"),
                        deletion=md.get("deletionTimestamp"),
                        ref=obj["spec"]["containers"][0]["image"],
                        containers=[dict(ready=c.get("ready"), running="running" in c["state"],
                                         imageID=c.get("imageID"), id=c.get("containerID"),
                                         restarts=c.get("restartCount")) for c in states]))
    return out


def listing(data):
    require(not data["metadata"].get("continue") and isinstance(data["items"], list),
            "incomplete list")
    return data["items"]


def compact_ata(data):
    out = []
    for obj in listing(data):
        md, status = obj["metadata"], obj.get("status", {})
        states = status.get("sourceStates", [])
        out.append([md["labels"].get(APP), md["uid"], md["resourceVersion"], md["generation"],
                    status.get("observedGeneration"), status.get("trustState"),
                    status.get("currentEnforcementAction"),
                    states[0].get("evidenceTimestamp") if len(states) == 1 and
                    states[0].get("observed") and states[0].get("type") == "ControlledEvidence" else None,
                    states[0].get("lastCheckedAt") if len(states) == 1 else None,
                    md.get("deletionTimestamp")])
    return out


def schedule(pair, pilot, calibration):
    if calibration:
        return pair["duration_s"], []
    if not pilot:
        return pair["duration_s"], pair["events"]
    times = [d["offset_ms"] for d in pair["events"]]
    return 30, [dict(d, offset_ms=3000 + int((d["offset_ms"] - min(times)) * 10000 /
                                               max(1, max(times) - min(times))))
                for d in pair["events"]]


class Arm:
    def __init__(self, path, journal, **kw):
        self.__dict__.update(kw)
        self.path, self.journal = path, journal
        self.duration, self.events = schedule(self.pair, self.pilot, self.calibration)
        self.lock = threading.Lock()
        self.refs = dict(zip(p5.SLOTS, self.images))
        self.meta = dict(target="kind-wsl", campaign=self.campaign, attempt_id=self.attempt,
                         namespace=self.namespace, pair_id=self.pair["pair_id"],
                         strategy=self.strategy, budget_cpm=self.pair["budget_cpm"],
                         pilot=self.pilot, calibration=self.calibration,
                         supplementary=self.attempt.startswith("supplementary-"),
                         host=socket.gethostname(), clock_resolution_s={
                             name: time.get_clock_info(name).resolution for name in ("time", "monotonic")})
        self.atapath = f"/apis/{ATA}/namespaces/{self.namespace}/artifacttrustassessments"
        self.core = f"/api/v1/namespaces/{self.namespace}"
        self.deppath = f"/apis/apps/v1/namespaces/{self.namespace}/deployments"
        self.ready, self.uids = None, {}
        self.seq = 0

    def log(self, name, start, end, result=None, rc=0, code=None, error=None):
        with self.lock:
            self.seq += 1
            row = dict(self.meta, event_id=uuid.uuid4().hex, seq=self.seq, name=name,
                       start=start, end=end, status="OK" if rc == 0 else "UNKNOWN",
                       returncode=rc, code=code, error=error, result=result)
            self.journal.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
            self.journal.flush()
            return row

    def call(self, name, url, *, port=None, body=None, view=lambda x: x, plaintext=False):
        start = stamp()
        conn = http.client.HTTPConnection("127.0.0.1", port or self.proxy_port, timeout=6)
        code = None
        try:
            conn.request("GET" if body is None else "POST", url,
                         body=None if body is None else json.dumps(body).encode(),
                         headers={"Content-Type": "application/json"})
            reply = conn.getresponse()
            code, payload = reply.status, reply.read()
            end = stamp()
            require(code in (200, 201), f"{name} HTTP {code}")
            result = view(payload.decode() if plaintext else json.loads(payload))
            return self.log(name, start, end, result=result, code=code)
        except Exception as exc:
            self.log(name, start, stamp(), rc=1, code=code, error=type(exc).__name__)
            raise
        finally:
            conn.close()

    def check_target(self):
        require(self.context == TARGET and self.campaign == CAMPAIGN, "wrong target")
        cfg = Path(self.kubeconfig)
        require(cfg.is_absolute() and cfg.is_file(), "dedicated kubeconfig required")
        ns = self.namespace
        require(re.fullmatch(r"trg-[a-z0-9-]{1,58}[a-z0-9]", ns), "namespace not dedicated")
        cmd = ["kubectl", "--context", self.context, "--kubeconfig", str(cfg),
               "--cache-dir", str(BASE / "tmp" / "p5-kubecache"),
               "--request-timeout=8s", "get", "namespace", ns, "-o", "jsonpath={.metadata.uid}"]
        start = stamp()
        try:
            cp = subprocess.run(cmd, capture_output=True, timeout=12, text=True)
        except Exception as exc:
            self.log("namespace-kubectl", start, stamp(), rc=1, error=type(exc).__name__)
            raise
        self.log("namespace-kubectl", start, stamp(), rc=cp.returncode,
                 result=cp.stdout.strip() if cp.returncode == 0 else None,
                 error="kubectl" if cp.returncode else None)
        require(cp.returncode == 0 and cp.stdout.strip(), "namespace identity unavailable")
        def ns_view(obj):
            md = obj["metadata"]
            require(md["uid"] == cp.stdout.strip() and md["name"] == ns and
                    md["labels"].get(LABEL) == self.campaign and not md.get("deletionTimestamp"),
                    "target mismatch")
            return md["uid"]
        self.call("namespace-proxy", self.core, view=ns_view)
        for group, url in (("assessment", self.atapath), ("deployment", self.deppath),
                           ("pod", self.core + "/pods")):
            require(self.call("residue-" + group, url, view=lambda obj: len(listing(obj)))["result"] == 0,
                    "residue")

    def create(self, url, body):
        def created(obj):
            md = obj["metadata"]
            require(md["name"] == body["metadata"]["name"] and md["namespace"] == self.namespace
                    and md["labels"][LABEL] == self.campaign and md["uid"], "create mismatch")
            return dict(uid=md["uid"], name=md["name"])
        return self.call("create-" + body["kind"], url, body=body, view=created)["result"]["uid"]

    def pods(self):
        rows = self.call("pods", self.core + "/pods", view=compact_pods)["result"]
        require(len(rows) <= 12, "extra pods")
        ids = {}
        for row in rows:
            slot = row["slot"]
            require(slot in self.refs and row["ref"] == self.refs[slot] and
                    row["namespace"] == self.namespace and row["campaign"] == self.campaign and
                    row["deletion"] is None, "pod mismatch")
            if len(row["containers"]) != 1 or row["phase"] != "Running":
                continue
            c = row["containers"][0]
            if not (c["running"] and c["ready"] and c["imageID"] and c["id"]):
                continue
            digest = row["ref"].split("@")[1]
            acceptable = self.image_ids.get(row["ref"], [digest])
            require(c["imageID"].split("@")[-1].split("://")[-1] in acceptable
                    and c["restarts"] == 0 and slot not in ids, "imageID, duplicate or restart")
            ids[slot] = (row["uid"], c["id"])
        if self.ready is not None:
            require(self.ready == ids, "workload continuity lost")
        if len(ids) == 12:
            self.ready = ids
            return True
        return False

    def atas(self):
        row = self.call("assessments", self.atapath, view=compact_ata)
        seen = {}
        for slot, uid, rv, gen, observed, state, action, evidence, checked, deletion in row["result"]:
            require(slot in self.uids and self.uids[slot] == uid and gen == 1 and not deletion
                    and slot not in seen and rv, "assessment changed")
            if observed == gen and evidence and checked:
                seen[slot] = state
        require(len(row["result"]) == 12, "missing assessment")
        return row, seen

    def read_metrics(self):
        from . import lab  # Linux-only liveness check, never imported by offline replay.
        identity = lab.operator_identity()
        def select(text):
            relevant = [line for line in text.splitlines() if line.startswith((
                "process_start_time_seconds ", "trustgap_collector_calls_total{",
                "trustgap_collector_calls_skipped_total{", "process_cpu_seconds_total ",
                "process_resident_memory_bytes "))]
            require(identity == lab.operator_identity(), "operator restarted during metrics scrape")
            return dict(metrics("\n".join(relevant), self.strategy), lines=relevant,
                        operator_identity=identity)
        return self.call("metrics", "/metrics", port=self.metrics_port, plaintext=True, view=select)

    def verify(self, record, ref, expected):
        require(record["signing_key_b64"] == self.public and
                record["statement"]["subject"] == ref and
                record["statement"]["status"] == expected and
                record["statement"]["version"] == (2 if expected == "revoked" else 1) and
                p5_source.source.verify_statement(record), "invalid or stale statement")

    def revoke(self, event):
        ref = self.refs[event["slot"]]
        def checked(record):
            self.verify(record, ref, "revoked")
            return dict(event=event, issued_at=record["statement"]["issued_at"],
                        server_committed_at=record["server_committed_at"])
        return self.call("revoke", "/admin/revoke/" + urllib.parse.quote(ref, safe=""),
                         port=self.source_port, body={}, view=checked)

    def setup(self):
        self.check_target()
        cfg, deps, atas = manifests(self.namespace, self.campaign, self.images, self.pair,
                                    self.strategy, self.source_port, self.public)
        initial = stamp()
        self.log("plan", initial, initial, result=dict(events=self.events, duration_s=self.duration,
                 refs=self.refs, specs=[x["spec"] for x in atas], columns=[
                 "slot","uid","rv","generation","observed_generation","state","action",
                 "evidence_timestamp","last_checked_at","deletion"]))
        self.create(self.core + "/configmaps", cfg)
        for dep in deps:
            self.create(self.deppath, dep)
        deadline = time.monotonic() + 90
        while not self.pods():
            require(time.monotonic() < deadline, "pods not ready")
            time.sleep(.5)
        for ata in atas:
            self.uids[ata["metadata"]["labels"][APP]] = self.create(self.atapath, ata)
        deadline = time.monotonic() + 45
        while True:
            sample, states = self.atas()
            if len(states) == 12 and all(s == "TRUSTED" for s in states.values()):
                break
            require(time.monotonic() < deadline, "initial assessments not trusted")
            time.sleep(.25)
        self.pods()
        if self.pair.get("warmup_ms", 0) and not self.pilot:
            start = stamp()
            time.sleep(self.pair["warmup_ms"] / 1000)
            self.log("window-shift", start, stamp(), result=self.pair["warmup_ms"])
            sample, states = self.atas()
            require(len(states) == 12 and set(states.values()) == {"TRUSTED"}, "shift safety gate")
            self.pods()
        self.before = sample
        # The source log follows socket writes and can lag the API observation slightly.
        deadline = time.monotonic() + 2
        while True:
            with self.srv.journal.lock:
                got = list(self.srv.journal.records)
            for x in got:
                self.verify(x["record"], x["subject"], "trusted")
            if {r["subject"] for r in got} == set(self.images):
                break
            require(time.monotonic() < deadline, "missing successful initial GET")
            time.sleep(.05)

    def measure(self):
        begin = self.read_metrics()
        t = begin["end"]
        stop = t["mono_ns"] + int(self.duration * 1e9)
        self.samples = [self.before]
        futures = []
        todo = list(self.events)
        poll = t["mono_ns"]
        pod_poll = poll + 5_000_000_000
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            while time.monotonic_ns() < stop:
                now = time.monotonic_ns()
                require(not self.srv.journal.failed.is_set(), "source failure")
                for f in futures:
                    if f.done():
                        f.result()
                if todo and now >= t["mono_ns"] + todo[0]["offset_ms"] * 1_000_000:
                    futures.append(pool.submit(self.revoke, todo.pop(0)))
                    continue
                if now >= poll:
                    sample, states = self.atas()
                    require(len(states) == 12, "status observation incomplete")
                    require(not (not futures and set(states.values()) != {"TRUSTED"}),
                            "unexpected pre-event transition")
                    self.samples.append(sample)
                    poll = now + 250_000_000
                    continue
                if now >= pod_poll:
                    self.pods()
                    pod_poll = now + 5_000_000_000
                    continue
                due = [poll, pod_poll, stop]
                if todo:
                    due.append(t["mono_ns"] + todo[0]["offset_ms"] * 1_000_000)
                time.sleep(max(0, min(.1, (min(due) - time.monotonic_ns()) / 1e9)))
            end = self.read_metrics()
            self.revocations = [f.result() for f in futures]
        require(not todo, "event not dispatched")
        sample, _ = self.atas()
        self.samples.append(sample)
        # Observe one further accepted check per artifact to bound both edge intervals.
        deadline = time.monotonic() + 30
        while True:
            with self.srv.journal.lock:
                covered = {x.get("subject") for x in self.srv.journal.records
                           if x["route"] == "get" and x["start"]["mono_ns"] >= stop
                           and x["status"] == "OK"}
            if covered == set(self.images):
                time.sleep(.25)
                self.samples.append(self.atas()[0])
                break
            if time.monotonic() >= deadline:
                # Retain starvation as an observed bound instead of discarding the arm.
                self.samples.append(self.atas()[0])
                break
            time.sleep(.25)
            self.samples.append(self.atas()[0])
        self.pods()
        self.begin, self.end = begin, end

    def account(self):
        path = BASE / "logs" / (self.attempt+"-collector.jsonl")
        require(path.resolve() == path and path.is_file(), "missing or linked collector journal")
        objects = [json.loads(line) for line in path.read_bytes().splitlines()]
        return p5_accounting.account(self.begin,self.end,objects,
                                    self.srv.journal.records,set(self.images),self.strategy,self.duration)

    def reduce(self):
        t = self.begin["end"]
        start, end = self.begin["result"], self.end["result"]
        identity = "operator_identity" if "operator_identity" in start or "operator_identity" in end else "process"
        require(start.get(identity) and start[identity] == end.get(identity) and start["calls"] <= end["calls"],
                "operator restart or counter reset")
        reads = [r for r in self.srv.journal.records if r["route"] == "get"]
        inv = {ref: slot for slot, ref in self.refs.items()}
        requests, accepted = [], {s: [] for s in self.refs}
        persisted = {s: {} for s in self.refs}
        def seconds(stamp):
            return (stamp["mono_ns"] - t["mono_ns"]) / 1e9
        for row in self.samples:
            for slot, _, _, _, _, state, _, evidence, _, _ in row["result"]:
                if evidence:
                    persisted[slot][utc_ns(evidence) // 10**9] = state
        for r in sorted(reads, key=lambda x: x["start"]["mono_ns"]):
            ref = r["subject"]
            slot = inv[ref]
            at = seconds(r["start"])
            if 0 <= at < self.duration:
                requests.append(dict(slot=slot, id=r["event_id"], request_id=r["request_id"],
                                     at_s=at, status=r["status"]))
            if r["status"] != "OK":
                continue
            rec = r["record"]
            expected = rec["statement"]["status"]
            self.verify(rec, ref, expected)
            # Corroborate each successful source response with a persisted evidence timestamp.
            left = r["start"]["utc_ns"] // 10**9
            right = (r["end"]["utc_ns"] + 200_000_000) // 10**9
            if any(persisted[slot].get(sec) == expected.upper() for sec in range(left, right + 1)):
                accepted[slot].append(seconds(r["end"]))
        result = dict(self.meta, duration_s=self.duration, complete=True, source_complete=True,
                      operator_uid=start[identity], operator_uid_end=end[identity],
                      calls_start=start["calls"], calls_end=end["calls"], skipped_start=start["skipped"],
                      skipped_end=end["skipped"], requests=requests, events=[], batches=0, retries=None,
                      metrics_window_s=seconds(self.end["end"]),
                      source_cpm=len(requests) * 60 / self.duration,
                      delta_calls_minus_requests=end["calls"]-start["calls"]-len(requests))
        if identity == "operator_identity":
            result.update(operator_identity_source="boot:pid:ticks",
                          process_start_time_seconds=[start["process"], end["process"]])
        result["accounting"] = self.account()
        require(len(requests)==result["accounting"]["nominal"]["gets"], "inconsistent nominal population")
        result["checks"] = {}
        for slot, times in accepted.items():
            prior = [x for x in times if x <= 0]
            after = [x for x in times if x >= self.duration]
            require(prior, "no verified check before window for " + slot)
            result["checks"][slot] = [prior[-1]] + [x for x in times if 0 < x < self.duration] + after[:1]
        for revoke in self.revocations:
            event = revoke["result"]["event"]
            slot = event["slot"]
            t0 = (utc_ns(revoke["result"]["issued_at"]) - t["utc_ns"]) / 1e9
            lower, bounds = 0, None
            for sample in self.samples:
                if seconds(sample["start"]) > self.duration + .5:
                    break
                state = next(o[5] for o in sample["result"] if o[0] == slot)
                if state == "REVOKED":
                    bounds = [lower, seconds(sample["end"])]
                    break
                lower = seconds(sample["start"])
            read_revoked = any(r["subject"] == self.refs[slot] and r["status"] == "OK" and
                               r["record"]["statement"]["status"] == "revoked" for r in reads)
            require(bounds is None or read_revoked, "unattributed state change")
            result["events"].append(dict(slot=slot, event_id=event["event_id"], t0_s=t0,
                read_revoked=read_revoked, displacement_s=t0 - event["offset_ms"]/1000,
                artifact_ref=self.refs[slot], trusted_ready=True, signed_verified=True,
                version_initial=1, version_revoked=2, state_bounds_s=bounds,
                observed_through_end=True, accepted_s=result["checks"][slot]))
            [post] = [r for r in self.srv.journal.records if r["route"] == "revoke"
                      and r["subject"] == self.refs[slot] and r["status"] == "OK"]
            result["events"][-1]["t0_bounds_s"] = [seconds(post[k]) for k in ("start", "end")]
        return result


def compress_journal(path):
    """Only invoked after our exclusive stream has closed successfully."""
    src = path / "p5.jsonl"
    dst = path / "p5.jsonl.gz"
    checksum = path / "p5.jsonl.sha256"
    require(all(x.resolve() == x for x in (src, dst, checksum)), "linked journal")
    require(BASE in path.parents and src.stat().st_nlink == 1, "journal ownership")
    raw_hash = hashlib.sha256(src.read_bytes()).hexdigest()
    with src.open("rb") as f, dst.open("xb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, compresslevel=5, mtime=0) as writer:
            shutil.copyfileobj(f, writer)
        out.flush()
        os.fsync(out.fileno())
    with gzip.open(dst, "rb") as f:
        require(hashlib.sha256(f.read()).hexdigest() == raw_hash, "gzip verification failed")
    with checksum.open("x", encoding="ascii") as f:
        f.write(raw_hash + "  p5.jsonl\n")
        f.flush()
        os.fsync(f.fileno())
    require(hashlib.sha256(src.read_bytes()).hexdigest() == raw_hash, "changed journal")
    src.unlink()


def run(*, campaign, attempt, namespace, kubeconfig, context, images, pair, strategy,
        metrics_port=18771, source_port=18773, pilot=False, proxy_port=18770, calibration=False,
        image_ids=None):
    """Caller owns dedicated operator, namespace, preflight, quota, lock and cleanup."""
    kwargs = locals().copy()
    kwargs["image_ids"] = image_ids or {}
    require(strategy in p5.STRATEGIES and context == TARGET and campaign == CAMPAIGN,
            "unsupported strategy or target")
    require((metrics_port, source_port, proxy_port) == (18771, 18773, 18770), "unexpected ports")
    require(len(images) == 12 and len(set(images)) == 12, "need 12 unique image references")
    scope = "pilots" if pilot or calibration else "raw"
    path = BASE / scope / p5_source.checked_id(attempt)
    require(path == path.resolve(), "linked path")
    path.mkdir(mode=0o700, exist_ok=False)
    with (path / "p5.jsonl").open("x", encoding="utf-8") as journal:
        arm = Arm(path, journal, **kwargs)
        try:
            with p5_source.make_server(scope, campaign, attempt, port=source_port,
                                       target="kind-wsl", embedded=True) as srv:
                arm.srv = srv
                arm.public = srv.RequestHandlerClass.store.public_key_b64
                thread = threading.Thread(target=srv.serve_forever, kwargs=dict(poll_interval=.05))
                thread.start()
                try:
                    arm.setup()
                    arm.measure()
                finally:
                    srv.shutdown()
                    thread.join(10)
            require(not srv.journal.failed.is_set(), "source instrumentation failed")
            row = arm.reduce()
            moment = stamp()
            arm.log("accounting", moment, moment, result=row["accounting"])
            if not pilot and not calibration:
                p5.analyze_arm(row, pair)
            with (path / "p5-arm.jsonl").open("x", encoding="utf-8") as out:
                out.write(json.dumps(row, allow_nan=False) + "\n")
                out.flush()
                os.fsync(out.fileno())
            now = stamp()
            arm.log("finished", now, now, result={"source_cpm": row["source_cpm"]})
        except BaseException as exc:
            now = stamp()
            arm.log("failed", now, now, rc=1, error=type(exc).__name__)
            raise
        finally:
            journal.flush()
            os.fsync(journal.fileno())
    compress_journal(path)
    return row
