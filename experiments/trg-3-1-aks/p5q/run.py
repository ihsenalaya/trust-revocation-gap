# SPDX-License-Identifier: Apache-2.0
"""AKS P5 qualifications. Run python3 -I -B /p5/run.py, one collector process.

Inputs are REGISTRY, REVISION, POD_UID, in-cluster credentials and the settings
of dual.put(). The supplied launcher may also be mounted beside dual.py.
The only controller credentials are its own standard in-cluster SA mounts.

Private replay: verify opening.json and the two attempt results in order using
result.json. Concatenate each attempt's ordered parts, check compressed_sha256,
gunzip, decode the JSON files mapping (relative path -> base64) and verify each
file against the result inventory. Keep each attempt in a separate replay root.
Use the AKS campaign and the prepared/assessments-before bindings for Flux
objects. No synthetic create-ArtifactTrustAssessment events are emitted.
"""
import base64
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

sys.path[:0] = ["/p5", str(Path(__file__).parent)]
import dual
import arm
import images
from src import p5, p5_live, p5_source

CAMPAIGN = "trg31-p5q"
RUNS = (("p5qu01", "PeriodicUniform"), ("p5qa01", "Adaptive"))
ROOT = Path("/evidence/p5q")
BINARY = Path("/trg-p5")
PIN = "51bff04106e34dcea56fe8e4c0c5f3092e4553190b3b6b5cd9f0430172872e29"
MODULES = ("arm.py", "images.py", "src/p5.py", "src/p5_source.py", "src/p5_live.py",
           "src/p5_accounting.py", "work/scripts/phase10/evidence_source.py")
FLAGS = ["--metrics-bind-address=127.0.0.1:18771", "--health-probe-bind-address=127.0.0.1:18772",
         "--max-concurrent-reconciles=1", "--leader-elect=false"]
LIMIT = 5 * 2**20
S, PERIOD, N = 10**9, 250000000, 481
now = time.monotonic_ns
cancelled = False


class Stop(ValueError):
    pass


def need(ok, code):
    if not ok:
        raise Stop(code)


def reason(exc):
    if isinstance(exc, (Stop, arm.Refusal)):
        code = str(exc)
    elif isinstance(exc, dual.Fault):
        code = exc.code
    elif isinstance(exc, ValueError):
        # Keep distinct historical predicates without logging exception text.
        code = "historical_" + digest(str(exc).encode())[:16]
    else:
        code = type(exc).__name__
    return code if isinstance(code, str) and re.fullmatch("[a-zA-Z0-9_]{1,96}", code) else "internal"


def stop_requested(signum, frame):
    global cancelled
    cancelled = True


def pack(x):
    return json.dumps(x, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def stamp():
    return [now(), time.time_ns(), now()]


def host():
    uid = os.environ["POD_UID"]
    need(re.fullmatch(r"[a-z0-9-]{1,128}", uid), "pod_uid")
    return dict(boot=digest(Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()),
                time_ns=digest(os.readlink("/proc/self/ns/time").encode()), uid=digest(uid.encode()))


def capacity():
    fs = os.statvfs(ROOT)
    need(ROOT.stat().st_dev != Path("/").stat().st_dev and fs.f_blocks
         and fs.f_bavail / fs.f_blocks > .40 and fs.f_bavail * fs.f_frsize > 60 * 2**30
         and (not fs.f_files or fs.f_favail / fs.f_files > .40), "capacity")


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def keep(path, raw):
    need(path.resolve() == path and ROOT in path.parents, "spool_path")
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    sync_dir(path.parent)


def put(name, raw):
    need(re.fullmatch(r"(?:(?:p5qu01|p5qa01)/)?[a-z][a-z0-9.-]{0,80}", name)
         and 0 < len(raw) <= LIMIT, "blob_scope")
    keep(ROOT / name, raw)
    sha = digest(raw)
    need(dual.put("p5q/" + name, raw) == sha, "replica_digest")
    return sha


def record(name, row):
    return put(name + ".json", pack(row))


class Clock:
    """AP202 brackets and tolerances at 4 Hz, one unbroken time domain."""

    def __init__(self):
        self.identity = host()
        self.rows = []
        self.failure = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.sample, name="clock", daemon=True)

    def sample(self):
        try:
            low = high = None
            with (ROOT / "clock.jsonl").open("xb", buffering=0) as out:
                while not self.done.is_set():
                    if self.rows:
                        due = self.rows[0][0] + len(self.rows)*PERIOD
                        while now() < due:
                            if self.done.wait(max(0, (due-now()) / S)):
                                return
                    p = stamp()
                    self.rows.append(p)
                    out.write(pack(p) + b"\n")
                    a, t, b = p
                    need(a <= b and b-self.rows[0][0] >= (len(self.rows)-1)*PERIOD, "clock_span")
                    if len(self.rows) > 1:
                        need(200000000 <= a-self.rows[-2][0] <= 300000000, "clock_interval")
                    low = min(low, t-b) if low is not None else t-b
                    high = max(high, t-a) if high is not None else t-a
                    need(high-low <= 5000000, "clock_range")
                    if len(self.rows) % 240 == 1:
                        need(self.identity == host(), "clock_domain")
                        capacity()
        except Exception as exc:
            self.failure = reason(exc)

    def gate(self):
        need(not cancelled, "interrupted")
        need(not self.failure, self.failure or "clock_failure")
        need(self.thread.is_alive() and (not self.rows or now()-self.rows[-1][0] <= 300000000),
             "clock_lost")

    def cover(self, count=0):
        cutoff = now()
        while len(self.rows) < count or not self.rows or self.rows[-1][0] < cutoff:
            self.gate()
            time.sleep(.015)
        self.gate()
        need(self.identity == host(), "clock_domain")
        return len(self.rows)

    def proof(self, n=None):
        rows = self.rows[:n]
        span = (max(t-a for a,t,b in rows) - min(t-b for a,t,b in rows)) if rows else None
        return dict(identity=self.identity, pre_count=N, period_ns=PERIOD, threshold_ns=5000000,
                    samples=rows, count=len(rows), span_ns=span, error=self.failure)


class Guarded(arm.Arm):
    """Stop at a call boundary on loss of the clock or controller, never reschedule."""
    proc = None

    def guard(self):
        self.clock.gate()
        if self.proc is not None:
            need(self.proc.poll() is None, "operator_exit")

    def _api(self, *args, **kw):
        self.guard()
        return super()._api(*args, **kw)

    def call(self, *args, **kw):
        self.guard()
        return super().call(*args, **kw)


def ready(a):
    end = now() + 20*S
    while now() < end:
        a.guard()
        conn = http.client.HTTPConnection("127.0.0.1", 18772, timeout=1)
        try:
            conn.request("GET", "/readyz")
            reply = conn.getresponse()
            body = reply.read(64)
            if reply.status == 200 and body.strip() == b"ok":
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(.1)
    raise Stop("operator_readiness")


def identity_event(log, attempt, position, proc):
    info = arm.identity(proc.pid, PIN)
    data = dict(attempt=attempt, position=position, **info, **p5_source.stamp())
    log.write(pack(data)+b"\n")
    log.flush()
    os.fsync(log.fileno())
    return info


def halt(proc, state):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            state["forced_stop"] = True
    else:
        state["unexpected_exit"] = True
    state["operator_exit"] = proc.returncode


def source_check(a, path):
    need(not a.srv.journal.failed.is_set() and a.srv.journal.file.closed, "source_failed")
    docs = {}
    for line in (path / "source/evidence_log.jsonl").read_bytes().splitlines():
        obj = json.loads(line)
        s = obj["statement"]
        key = s["subject"], s["version"]
        need(key[0] in a.images and key not in docs and key[1] in (1, 2), "issuance_duplicate")
        a.verify(obj, key[0], "trusted" if key[1] == 1 else "revoked")
        docs[key] = obj["payload_sha256"]
    need(len(docs) == 24, "issuance_count")
    access = [json.loads(x) for x in (path / "source/access.jsonl").read_bytes().splitlines()]
    need(access == a.srv.journal.records, "source_journal")
    for n, x in enumerate(access, 1):
        need(x["seq"] == n and x["status"] == "OK" and x["http_code"] == 200
             and x["attempt"] == a.attempt and x["campaign"] == CAMPAIGN and x["target"] == "aks"
             and (x["method"], x["route"]) in (("GET", "get"), ("POST", "revoke")), "source_access")
        obj = x["record"]
        a.verify(obj, x["subject"], obj["statement"]["status"])
        need(docs[x["subject"], obj["statement"]["version"]] == obj["payload_sha256"], "source_payload")


def log_files(attempt):
    return {k: "logs/" + attempt + "-" + k + ".jsonl" for k in ("transport", "status", "collector")}


def archive(folder, attempt, state):
    # No recursive collection. In particular no environment, credentials, Go
    # diagnostic output or opaque application files are uploaded.
    files = list(log_files(attempt).values()) + ["logs/identities.jsonl"]
    files += ["pilots/" + attempt + "/" + s for s in (
        "p5.jsonl", "p5-arm.jsonl", "source/public.raw", "source/evidence_log.jsonl",
        "source/access.jsonl")]
    files += ["clock.json"]
    encoded = {}
    state["files"] = {}
    state["absent"] = []
    for rel in files:
        p = folder / rel
        if not os.path.lexists(p):
            state["absent"].append(rel)
            continue
        need(p.resolve() == p and p.is_file() and p.stat().st_nlink == 1, "evidence_path")
        with p.open("rb") as f:
            os.fsync(f.fileno())
            raw = f.read()
        sync_dir(p.parent)
        state["files"][rel] = dict(bytes=len(raw), sha256=digest(raw))
        encoded[rel] = base64.b64encode(raw).decode("ascii")
    bundle = gzip.compress(pack(dict(files=encoded)), compresslevel=5, mtime=0)
    state["compressed_sha256"] = digest(bundle)
    state["parts"] = []
    for pos in range(0, len(bundle), LIMIT):
        name = "evidence.json.gz" if len(bundle) <= LIMIT else "evidence.json.gz.%03d" % (pos//LIMIT)
        payload = bundle[pos:pos+LIMIT]
        sha = put(attempt + "/" + name, payload)
        state["parts"].append(dict(name=name, bytes=len(payload), sha256=sha))
    state["archive_verified"] = True


def acquire(state, folder, path, plan, clock, old_key):
    attempt = state["attempt"]
    logs = {k: folder / v for k,v in log_files(attempt).items()}
    p5_source.ROOT = folder
    # Fresh namespace, journal, source, signing key and subprocess per arm.
    state["phase"] = "source"
    with (path / "p5.jsonl").open("x", encoding="utf-8", newline="\n") as journal:
        a = None
        try:
            with p5_source.make_server("pilots", CAMPAIGN, attempt, port=18773,
                                       target="aks", embedded=True) as srv:
                key_id = digest((path / "source/public.raw").read_bytes())
                need(key_id != old_key, "source_key_reused")
                state["key_sha256"] = key_id
                a = Guarded(path, journal, campaign=CAMPAIGN, attempt=attempt, namespace=plan["namespace"],
                            strategy=plan["strategy"], pair=plan["pair"], images=plan["images"],
                            registries={plan["registry"]}, image_ids=plan["image_ids"],
                            srv=srv, collector_log=logs["collector"])
                a.clock = clock
                thread = threading.Thread(target=srv.serve_forever, kwargs=dict(poll_interval=.05))
                thread.start()
                try:
                    state["phase"] = "prepare"
                    a.prepare()
                    clock.gate()
                    state["phase"] = "operator"
                    env = {k: os.environ[k] for k in (
                        "PATH", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT")}
                    env.update(TRG_NAMESPACE=plan["namespace"],
                               **{"TRG_"+k.upper(): str(v) for k,v in logs.items()})
                    with (folder / "logs/identities.jsonl").open("xb") as ids:
                        proc = subprocess.Popen([str(BINARY), *FLAGS], cwd=folder, env=env,
                                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                                stderr=subprocess.DEVNULL, close_fds=True)
                        a.proc = proc
                        try:
                            ready(a)
                            info = identity_event(ids, attempt, "start", proc)
                            state["operator_identity"] = info["identity"]
                            state["phase"] = "trusted"
                            a.setup(operator=info)
                            state["phase"] = "measurement"
                            state["measurement_started"] = True
                            a.measure()
                            a.guard()
                            need(identity_event(ids, attempt, "end", proc) == info, "operator_changed")
                        finally:
                            halt(proc, state)
                        need(not state.get("forced_stop") and not state.get("unexpected_exit")
                             and state["operator_exit"] == 0, "operator_stop")
                finally:
                    srv.shutdown()
                    thread.join(10)
                    need(not thread.is_alive(), "source_shutdown")
            state["phase"] = "reduce"
            clock.gate()
            source_check(a, path)
            row = a.reduce()
            t = p5_source.stamp()
            a.log("accounting", t, t, result=row["accounting"])
            raw = pack(row)+b"\n"
            keep(path / "p5-arm.jsonl", raw)
            state.update(arm_sha256=digest(raw), events=len(row["events"]),
                         requests=len(row["requests"]), source_cpm=row["source_cpm"],
                         detections=sum(e["state_bounds_s"] is not None for e in row["events"]),
                         calls=row["calls_end"]-row["calls_start"])
            t = p5_source.stamp()
            a.log("finished", t, t, result={"source_cpm":row["source_cpm"]})
        except Exception as exc:
            if a is not None:
                t = p5_source.stamp()
                a.log("failed", t, t, rc=1, error=reason(exc))
            raise
        finally:
            journal.flush()
            os.fsync(journal.fileno())


def proof_started(path, refs):
    log = path / "source/evidence_log.jsonl"
    if not log.exists() or not log.stat().st_size:
        return False
    with log.open("rb") as f:
        first = json.loads(f.readline())
    statement = first["statement"]
    key = base64.b64encode((path / "source/public.raw").read_bytes()).decode()
    need(first["signing_key_b64"] == key and statement["subject"] in refs and
         statement["version"] == 1 and statement["status"] == "trusted" and
         p5_source.source.verify_statement(first), "first_proof")
    return True


def fail(state, exc):
    state["completed"] = False
    state.setdefault("error", reason(exc))
    state.setdefault("errors", []).append(dict(phase=state["phase"], reason=reason(exc)))


def run_arm(state, common, clock, previous):
    attempt, strategy = state["attempt"], state["strategy"]
    folder = ROOT / attempt
    path = folder / "pilots" / attempt
    state.update(phase="plan", started=stamp(), attempted=None, measurement_started=False,
                 archive_verified=False, completed=False)
    plan = dict(common, attempt=attempt, strategy=strategy, namespace=arm.TARGETS[strategy],
                previous_result_sha256=previous.get("result_sha256"))
    folder.mkdir(mode=0o700)
    try:
        path.mkdir(mode=0o700, parents=True)
        (folder / "logs").mkdir(mode=0o700)
        capacity()
        clock.gate()
        state["plan_sha256"] = record(attempt + "/plan", plan)
        clock.gate()
        acquire(state, folder, path, plan, clock, previous.get("key_sha256"))
        state["phase"] = "clock"
        clock.cover()
    except Exception as exc:
        fail(state, exc)
    try:
        state["attempted"] = proof_started(path, plan["images"])
        if not state.get("error"):
            need(state["attempted"], "proof_missing")
    except Exception as exc:
        fail(state, exc)
    state["acquisition_phase"] = state["phase"]
    state["phase"] = "archive"
    try:
        proof = clock.proof()
        state["clock_samples"] = proof["count"]
        keep(folder / "clock.json", pack(proof))
        archive(folder, attempt, state)
        if not state.get("error"):
            need(not state["absent"] and all(v["bytes"] for v in state["files"].values()),
                 "journal_missing")
            clock.gate()
            state.update(completed=True, phase="acquired")
    except Exception as exc:
        fail(state, exc)
    state["ended"] = stamp()
    state["result_sha256"] = record(attempt + "/result", state)
    return state


def inputs():
    registry, revision = os.environ["REGISTRY"], os.environ["REVISION"]
    need(re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io", registry), "registry")
    need(re.fullmatch("[0-9a-f]{40}", revision), "revision")
    need(file_sha(BINARY) == PIN and sys.version_info[:3] == (3,12,16), "runtime_pin")
    pair = arm.pilot_pair()
    duration, events = p5_live.schedule(pair, True, False)
    rows = list(images.variants())
    need([v["slot"] for v in rows] == list(p5.SLOTS) and pair["pair_id"] == "p5-120-08"
         and duration == 30 and len(events) == 12, "pilot_plan")
    refs = [registry+"/trg/p5@"+v["manifest"] for v in rows]
    pins = {r:[v["manifest"],v["config"]] for r,v in zip(refs, rows, strict=True)}
    return dict(schema="trg.aks.p5q.plan/1", campaign=CAMPAIGN, protocol="2.1-kind",
                target="aks", revision=revision, operator_sha256=PIN, operator_flags=FLAGS,
                modules={k:file_sha(Path("/p5") / k) for k in MODULES},
                runner_sha256=file_sha(Path(__file__)), dual_sha256=file_sha(Path(dual.__file__)),
                registry=registry, images=refs, image_ids=pins, slots=list(p5.SLOTS), pair=pair,
                duration_s=duration, events=events, pilot=True, calibration=False)


def session():
    need(ROOT.parent.resolve() == ROOT.parent and ROOT.parent.stat().st_dev != Path("/").stat().st_dev,
         "evidence_mount")
    ROOT.mkdir(mode=0o700)
    sync_dir(ROOT.parent)
    attempts = [dict(attempt=i, strategy=s, namespace=arm.TARGETS[s], phase="not_started",
                     attempted=False, completed=False) for i,s in RUNS]
    result = dict(schema="trg.aks.p5q.result/1", campaign=CAMPAIGN, phase="opening",
                  attempts=attempts, started=stamp(), completed=False, scientific_verdict=None)
    clock = Clock()
    opening = dict(schema="trg.aks.p5q.opening/1", campaign=CAMPAIGN, identity=clock.identity,
                   started=result["started"], attempts=attempts, revision=os.environ.get("REVISION",""))
    need(re.fullmatch("[0-9a-f]{40}", opening["revision"]), "revision")
    result["opening_sha256"] = record("opening", opening)
    print("P5Q_OPENED", flush=True)
    try:
        result["phase"] = "preflight"
        capacity()
        common = inputs()
        result["phase"] = "prequalification"
        clock.thread.start()
        clock.cover(N)
        pre = clock.proof(N)
        need(pre["count"] == N and pre["span_ns"] <= 5000000 and not pre["error"], "pre_clock")
        result["pre_sha256"] = record("clock-pre", pre)
        common.update(opening_sha256=result["opening_sha256"], pre_sha256=result["pre_sha256"])
        prev = {}
        for state in attempts:
            clock.gate()
            result["phase"] = state["attempt"]
            run_arm(state, common, clock, prev)
            print("P5Q_ARM", state["attempt"], state["completed"], state.get("error","none"), flush=True)
            need(state["completed"] and state["archive_verified"] and state["result_sha256"],
                 "arm_incomplete")
            prev = state
        result["phase"] = "close"
        clock.cover()
        capacity()
    except Exception as exc:
        fail(result, exc)
    finally:
        clock.done.set()
        if clock.thread.ident is not None:
            clock.thread.join(3)
        try:
            proof = clock.proof()
            result["clock_sha256"] = record("clock", proof)
            result.update(clock_samples=proof["count"], span_ns=proof["span_ns"])
            need(not clock.thread.is_alive() and not clock.failure and not cancelled
                 and proof["count"] >= N and proof["span_ns"] <= 5000000, "clock_incomplete")
        except Exception as exc:
            fail(result, exc)
        result["completed"] = not result.get("error") and all(x["completed"] for x in attempts)
        result["ended"] = stamp()
        result_sha = record("result", result)
    print("P5Q_END", result["completed"], result["phase"], result_sha, flush=True)
    return 0 if result["completed"] else 2


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop_requested)
    try:
        sys.exit(session())
    except Exception as exc:
        print("P5Q_REFUSED", reason(exc), flush=True)
        sys.exit(2)
