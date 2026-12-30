# SPDX-License-Identifier: Apache-2.0
"""AKS TRG 3.1 P5, one to three sequential pairs. Run python3 -I -B /p5/run.py, one collector process.

Inputs are REGISTRY, REVISION, POD_UID, in-cluster credentials and the settings
of dual.put(). /p5/operator.sha256 pins the rebuilt controller. HC_FIRST and
HC_LAST are decimal ranks (1..60), HC_UNTIL is a strict UTC Z timestamp and
HC_PREVIOUS_SHA256 binds the last dual result. Use hc/rNN/ for each rank.
Each rank is exclusive, receives its own clock qualification and starts only
after the previous two replicas have been checked. No in-place resume.
The only controller credentials are its own standard in-cluster SA mounts.

Private replay: verify opening.json and the two attempt results in order using
result.json. Concatenate each attempt's ordered parts, check compressed_sha256,
gunzip, decode the JSON files mapping (relative path -> base64) and verify each
file against the result inventory. Keep each attempt in a separate replay root.
Use the AKS campaign and the prepared/assessments-before bindings for Flux
objects. No synthetic create-ArtifactTrustAssessment events are emitted.
"""
from datetime import datetime, timezone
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

CAMPAIGN = "trg31-hc"
VERSION = "AKS-3.1-multi"
BASE = Path("/evidence/hc")
ROOT = None
wall_stop = mono_stop = last_progress = 0
BINARY = Path("/trg-p5")
PIN_PATH = Path("/p5/operator.sha256")
MODULES = ("arm.py", "images.py", "build.py", "plan.py", "multi.py", "primary.jsonl", "src/p5.py", "src/p5_source.py", "src/p5_live.py",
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
    need(re.fullmatch(r"(?:(?:hc[ua](?:0[1-9]|[1-5][0-9]|60))/)?[a-z][a-z0-9.-]{0,80}", name)
         and 0 < len(raw) <= LIMIT, "blob_scope")
    keep(ROOT / name, raw)
    sha = digest(raw)
    global last_progress
    need(dual.put("hc/" + ROOT.name + "/" + name, raw) == sha, "replica_digest")
    last_progress = now()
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
        permitted(90)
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


def identity_event(log, attempt, position, proc, expected):
    info = arm.identity(proc.pid, expected)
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
    files += ["raw/" + attempt + "/" + s for s in (
        "p5.jsonl", "p5-arm.jsonl", "multi.json", "source/public.raw", "source/evidence_log.jsonl",
        "source/access.jsonl")]
    files += ["clock.json", "logs/multi.jsonl"]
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


def runtime(a, plan, state):
    import multi
    env = multi.runtime(a, plan["namespace"], plan["pair"], plan["strategy"])
    need(type(env) is dict and set(env) == {"TRG31_PLAN", "TRG31_BACKEND", "TRG31_CILIUM"}
         and env["TRG31_BACKEND"] == "B" and env["TRG31_CILIUM"] == "0", "multi_env")
    path = Path(env["TRG31_PLAN"])
    need(path == a.path / "multi.json" and path.resolve() == path and path.is_file()
         and path.stat().st_size <= 2**20, "multi_path")
    raw = path.read_bytes()
    item = json.loads(raw)
    need(set(item) == {"version","mode","action","strategy","tauSeconds","budgetPerMinute",
                       "kubeQPS","kubeBurst","targets"} and item["version"] == 1
         and item["mode"] == "native" and item["action"] == "audit"
         and item["strategy"] == a.strategy and item["budgetPerMinute"] == a.pair["budget_cpm"]
         and item["kubeQPS"] == 20 and item["kubeBurst"] == 30,
         "multi_inventory")
    targets = []
    for slot, cls in p5.SLOTS.items():
        spec = a.atas_expected[slot]["spec"]
        need(str(item["tauSeconds"]) + "s" == spec["stalenessBudget"], "multi_tau")
        source = spec["sources"][0]
        name = f"p5-r{plan['rank']:02d}-" + slot
        need(a.atas_expected[slot]["metadata"]["name"] == name, "assessment_rank")
        targets.append(dict(namespace=a.namespace, assessment=name, workload="p5-"+slot,
                            image=a.refs[slot], criticality=cls,
                            degradedSeconds=int(source["degradedCeiling"][:-1]),
                            untrustedSeconds=int(source["untrustedCeiling"][:-1])))
    need(pack(item["targets"]) == pack(targets), "multi_targets")
    state["inventory_sha256"] = digest(raw)
    need(pack(item) == raw, "multi_bytes")
    return env


TRACE_FIELDS = {
    "start": "session plan_sha256 targets action backend mode strategy concurrency budget_per_minute",
    "dispatch": "session slot class request_id due_ns start_ns wait_ns attempt ready inflight aged",
    "end": "session slot request_id class start_ns end_ns duration_ns attempt source_calls source_bad_http result due_ns retry_ns exhausted",
    "source": "slot request_id collector_id grant_ns call increment start end_headers code transport_ok",
    "audit": "slot type reason",
}


def collect_multi(pipe, target, state, failed):
    """Emit only known structured dispatch records. Never store stderr or raw stdout."""
    try:
        with pipe, target.open("xb") as f:
            counts = {k:0 for k in TRACE_FIELDS}
            for raw in pipe:
                if not raw.startswith(b"{"):
                    continue
                x = json.loads(raw)
                kind = str(x.get("event", "")).removeprefix("trg31_multi_")
                if kind not in counts or x.get("event") != "trg31_multi_" + kind:
                    continue
                need(len(raw) < 32768 and set(x) == {"event","clock",*TRACE_FIELDS[kind].split()},
                     "multi_schema")
                for k,v in x.items():
                    if k in ("clock","increment","start","end_headers"):
                        need(type(v) is dict and set(v) == {"utc_ns","lo_ns","hi_ns"}
                             and all(type(n) is int and n > 0 for n in v.values())
                             and v["lo_ns"] <= v["hi_ns"], "multi_clock")
                    else:
                        need(type(v) in (int,bool) or (type(v) is str and
                             re.fullmatch(r"[a-zA-Z0-9._:-]{1,160}", v)), "multi_field")
                counts[kind] += 1
                if kind == "start":
                    need(x["plan_sha256"] == state["inventory_sha256"] and x["backend"] == "B"
                         and x["strategy"] == state["strategy"] and x["action"] == "audit"
                         and x["mode"] == "native" and x["targets"] == 12 and x["concurrency"] == 1,
                         "multi_start")
                f.write(pack(x)+b"\n")
            f.flush()
            os.fsync(f.fileno())
            state["multi_counts"] = counts
            need(counts["start"] == 1 and counts["dispatch"] == counts["end"] >= 12
                 and counts["source"] >= 12, "multi_incomplete")
    except Exception as exc:
        failed.append(reason(exc))


def acquire(state, folder, path, plan, clock, old_key):
    attempt = state["attempt"]
    logs = {k: folder / v for k,v in log_files(attempt).items()}
    p5_source.ROOT = folder
    # Fresh namespace, journal, source, signing key and subprocess per arm.
    state["phase"] = "source"
    with (path / "p5.jsonl").open("x", encoding="utf-8", newline="\n") as journal:
        a = None
        try:
            with p5_source.make_server("raw", CAMPAIGN, attempt, port=18773,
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
                    env.update(runtime(a, plan, state))
                    clock.gate()
                    with (folder / "logs/identities.jsonl").open("xb") as ids:
                        proc = subprocess.Popen([str(BINARY), *FLAGS], cwd=folder, env=env,
                                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                                stderr=subprocess.DEVNULL, close_fds=True)
                        a.proc = proc
                        failed = []
                        writer = threading.Thread(target=collect_multi, args=(
                            proc.stdout, folder / "logs/multi.jsonl", state, failed), daemon=True)
                        try:
                            writer.start()
                            ready(a)
                            info = identity_event(ids, attempt, "start", proc, plan["operator_sha256"])
                            state["operator_identity"] = info["identity"]
                            state["phase"] = "trusted"
                            a.setup(operator=info)
                            state["phase"] = "measurement"
                            state["measurement_started"] = True
                            a.measure()
                            a.guard()
                            need(identity_event(ids, attempt, "end", proc, plan["operator_sha256"]) == info, "operator_changed")
                        finally:
                            halt(proc, state)
                            if writer.ident is not None:
                                writer.join(8)
                        need(not writer.is_alive() and not failed, failed[0] if failed else "multi_pending")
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
            state["analysis"] = p5.analyze_arm(row, a.pair)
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


def run_arm(state, common, clock, previous, lineage):
    attempt, strategy = state["attempt"], state["strategy"]
    folder = ROOT / attempt
    path = folder / "raw" / attempt
    state.update(phase="plan", started=stamp(), attempted=None, measurement_started=False,
                 archive_verified=False, completed=False)
    plan = dict(common, attempt=attempt, strategy=strategy, namespace=arm.TARGETS[strategy],
                unit=lineage["id"], lineage=lineage, version_source=lineage["version_source"],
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
        need(state["operator_identity"] != previous.get("operator_identity"), "operator_reuse")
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


def lineage_rows(pair, rank):
    """Match both ordered strategy arms to the pinned 420-position queue."""
    import plan as schedule
    rows = schedule.p5_rows(block=rank)
    need(len(rows) == 2, "plan_count")
    window = {key: pair[key] for key in ("duration_s", "warmup_ms", "events")}
    for row, strategy in zip(rows, pair["order"], strict=True):
        stimulus = row["stimulus"]
        need(row["version"] == VERSION and row["famille"] == "historique_31"
             and row["serie"] == "p5" and row["etape"] == "main" and row["contrat"] == "p5"
             and row["id"] == stimulus["id"] and stimulus["exp"] == "p5"
             and stimulus["pair"] == pair and stimulus["strategy"] == strategy
             and stimulus["block"] == rank and row["execution"]["workers"] == 1
             and row["execution"]["window"] == window, "plan_link")
    if rank == 1:
        need(pair["pair_id"] == "p5v3-120-07" and pair["budget_cpm"] == 120
             and pair["order"] == ["Adaptive", "PeriodicUniform"] and pair["warmup_ms"] == 3109
             and [e["offset_ms"] for e in pair["events"]] == [
                 10790,11933,12033,18604,21978,22335,22869,23563,23872,25464,26820,26864]
             and [r["position_source"] for r in rows] == [9, 10]
             and all(r["version_source"] == "1.0" and r["protocole_sha256"] ==
                     "1e2da9ff8bfb803388e8a11055b2a68ebee89d2959298f4f29e5233265fddfb3"
                     for r in rows), "first_pair")
    return rows


def inputs(pair, rank):
    registry, revision = os.environ["REGISTRY"], os.environ["REVISION"]
    need(re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io", registry), "registry")
    need(re.fullmatch("[0-9a-f]{40}", revision), "revision")
    pin = PIN_PATH.read_text("ascii")
    need(re.fullmatch(r"[a-f0-9]{64}\n?", pin), "operator_pin_format")
    pin = pin.rstrip("\n")
    need(file_sha(BINARY) == pin and sys.version_info[:3] == (3,12,16), "runtime_pin")
    duration, events = p5_live.schedule(pair, False, False)
    rows = list(images.variants())
    need([v["slot"] for v in rows] == list(p5.SLOTS) and duration == 72
         and events == pair["events"] and len(events) == 12, "main_plan")
    refs = [registry+"/trg/p5@"+v["manifest"] for v in rows]
    pins = {r:[v["manifest"],v["config"]] for r,v in zip(refs, rows, strict=True)}
    return dict(schema="trg.aks.hc.plan/1", campaign=CAMPAIGN, protocol=VERSION,
                version=VERSION, famille="historique_31", serie="p5", rank=rank,
                target="aks", revision=revision, operator_sha256=pin, operator_flags=FLAGS,
                modules={k:file_sha(Path("/p5") / k) for k in MODULES},
                runner_sha256=file_sha(Path(__file__)), dual_sha256=file_sha(Path(dual.__file__)),
                registry=registry, images=refs, image_ids=pins, slots=list(p5.SLOTS), pair=pair,
                duration_s=duration, warmup_ms=pair["warmup_ms"], events=events, pilot=False, calibration=False)


def one_rank(rank, batch, predecessor_receipt):
    ROOT.mkdir(mode=0o700)
    sync_dir(ROOT.parent)
    pair = arm.main_pair(p5.plan(accelerated=True)[rank-1]["pair_id"])
    attempts = [dict(attempt="hc" + ("u" if s == "PeriodicUniform" else "a") + f"{rank:02d}",
                     strategy=s, namespace=arm.TARGETS[s], phase="not_started",
                     attempted=False, completed=False) for s in pair["order"]]
    result = dict(schema="trg.aks.hc.result/1", campaign=CAMPAIGN, phase="opening",
                  batch=batch, predecessor=predecessor_receipt,
                  version=VERSION, pair_id=pair["pair_id"], rank=rank,
                  attempts=attempts, started=stamp(), completed=False, scientific_verdict=None)
    clock = Clock()
    opening = dict(schema="trg.aks.hc.opening/1", campaign=CAMPAIGN, identity=clock.identity,
                   batch=batch, predecessor=predecessor_receipt,
                   version=VERSION, pair_id=pair["pair_id"], rank=rank,
                   started=result["started"], attempts=attempts, revision=os.environ.get("REVISION",""))
    need(re.fullmatch("[0-9a-f]{40}", opening["revision"]), "revision")
    result["opening_sha256"] = record("opening", opening)
    print("HC_OPENED", flush=True)
    try:
        result["phase"] = "preflight"
        capacity()
        common = inputs(pair, rank)
        rows = lineage_rows(pair, rank)
        common.update(lineage_pins=lineage_pins(), predecessor=predecessor_receipt, batch=batch)
        need(common["lineage_pins"][2*rank-2:2*rank] == [digest(pack(r)) for r in rows], "lineage_pins")
        result["phase"] = "prequalification"
        clock.thread.start()
        clock.cover(N)
        pre = clock.proof(N)
        need(pre["count"] == N and pre["span_ns"] <= 5000000 and not pre["error"], "pre_clock")
        result["pre_sha256"] = record("clock-pre", pre)
        common.update(opening_sha256=result["opening_sha256"], pre_sha256=result["pre_sha256"])
        prev = {}
        for state, lineage in zip(attempts, rows, strict=True):
            clock.gate()
            state.update(unit=lineage["id"], version_source=lineage["version_source"])
            result["phase"] = state["attempt"]
            run_arm(state, common, clock, prev, lineage)
            print("HC_ARM", state["attempt"], state["completed"], state.get("error","none"), flush=True)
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
    print("HC_END", result["completed"], result["phase"], result_sha, flush=True)
    return result, result_sha


def request_limits():
    fields = [os.environ[k] for k in ("HC_FIRST", "HC_LAST", "HC_PREVIOUS_SHA256", "HC_UNTIL")]
    need(all(re.fullmatch(r"[1-9]|[1-5][0-9]|60", v) for v in fields[:2]), "range")
    first, last = map(int, fields[:2])
    pin, until = fields[2:]
    need(first <= last <= first + 2 and re.fullmatch("[a-f0-9]{64}", pin), "batch")
    need(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", until), "session_until")
    utc = int(datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()) * S
    seed = stamp()
    global wall_stop, mono_stop, last_progress
    wall_stop = utc
    mono_stop = seed[0] + min(1920*S, wall_stop - seed[1])
    last_progress = seed[0]
    permitted(600)
    return dict(first=first, last=last, until=until, anchor=seed, previous_sha256=pin)


def permitted(seconds):
    need(not cancelled, "interrupted")
    need(now()-last_progress < 900*S, "no_progress")
    need(now()+seconds*S <= mono_stop and time.time_ns()+seconds*S <= wall_stop, "session_limit")


def previous_file(name, expected=None):
    """GET only. No account listing, no writes, and no authority outside these receipts."""
    need(re.fullmatch(r"(?:h31/(?:h31[ua]01/)?|hc/r(?:0[1-9]|[1-5][0-9]|60)/"
                      r"(?:hc[ua](?:0[1-9]|[1-5][0-9]|60)/)?)(?:opening|result)\.json", name),
         "predecessor_scope")
    tenant, stores = dual._config()
    a, b = [dual._transfer(tenant, replica, name)[1] for replica in stores]
    need(a == b and a and len(a) <= LIMIT, "predecessor_replicas")
    if expected is not None:
        need(digest(a) == expected, "predecessor_hash")
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), "predecessor_duplicate")
        return obj
    obj = json.loads(a, object_pairs_hook=unique)
    need(type(obj) is dict, "predecessor_format")
    return obj, digest(a)


def predecessor(prefix, rank, pin, *, retry=False):
    """Accept an exact earlier rank receipt, never an exit code or a missing blob."""
    legacy = prefix == "h31"
    ns = "h31" if legacy else "hc"
    campaign = "trg31-" + ns
    prior, sha = previous_file(prefix + "/result.json", pin)
    opened, _ = previous_file(prefix + "/opening.json", prior["opening_sha256"])
    pair = p5.plan(accelerated=True)[rank-1]
    expected = [ns + ("u" if s == "PeriodicUniform" else "a") + f"{rank:02d}"
                for s in pair["order"]]
    for obj, kind in ((opened, "opening"), (prior, "result")):
        need(obj["schema"] == f"trg.aks.{ns}.{kind}/1" and obj["rank"] == rank
             and obj["version"] == VERSION and obj["campaign"] == campaign
             and obj["pair_id"] == pair["pair_id"] and obj["started"] == prior["started"]
             and [x["attempt"] for x in obj["attempts"]] == expected
             and [x["strategy"] for x in obj["attempts"]] == pair["order"], "predecessor_identity")
    need(prior["ended"][1] >= prior["started"][1], "prior_time")
    for x in prior["attempts"]:
        if x["phase"] != "not_started":
            raw, _ = previous_file(prefix + "/" + x["attempt"] + "/result.json", x["result_sha256"])
            need(pack(raw) == pack({k:v for k,v in x.items() if k != "result_sha256"}),
                 "predecessor_arm")
    if retry:
        need(legacy and rank == 1 and prior["completed"] is False
             and all(x["completed"] is False and x.get("measurement_started", False) is False
                     and "arm_sha256" not in x and "analysis" not in x for x in prior["attempts"]),
             "retry_measured")
        a,b = prior["attempts"]
        need(b["phase"] == "not_started" and b["attempted"] is False, "retry_second")
        if a["phase"] == "not_started":
            need(prior["phase"] in ("preflight", "prequalification")
                 and prior.get("error") in ("clock_range","clock_lost","clock_interval","clock_span",
                                            "clock_domain","pre_clock","capacity","runtime_pin"),
                 "retry_preflight")
            cause = prior["error"]
        else:
            need(prior["error"] == "arm_incomplete" and a.get("archive_verified") is True
                 and a.get("acquisition_phase") in ("source","prepare","operator","trusted")
                 and a.get("errors") and re.fullmatch(r"[a-zA-Z0-9_]{1,96}", a["error"])
                 and a["errors"][0] == dict(phase=a["acquisition_phase"],reason=a["error"])
                 and a["error"] != "interrupted", "retry_unsubstantiated")
            cause = a["error"]
        return dict(prefix=prefix, rank=rank, sha256=sha, disposition="technical_before_measure",
                    cause=cause)
    need(prior["completed"] is True and prior["phase"] == "close" and not prior.get("error")
         and all(x["completed"] is True and x["attempted"] is True and x["measurement_started"] is True
                 and x["archive_verified"] is True and x["phase"] == "acquired"
                 and x["events"] == 12 and not x["absent"] and not x.get("error")
                 and x["arm_sha256"] == x["files"]["raw/"+x["attempt"]+"/p5-arm.jsonl"]["sha256"]
                 for x in prior["attempts"]), "prior_not_sealed")
    return dict(prefix=prefix, rank=rank, sha256=sha, disposition="acquired")


def start_link(batch):
    first, pin = batch["first"], batch["previous_sha256"]
    if first == 1:
        return predecessor("h31", 1, pin, retry=True)
    if first == 2:
        _, legacy = previous_file("h31/result.json")
        if legacy == pin:
            return predecessor("h31", 1, pin)
        refusal = predecessor("h31", 1, legacy, retry=True)
        recovered, _ = previous_file("hc/r01/result.json", pin)
        need(recovered["predecessor"] == refusal, "retry_link")
    return predecessor(f"hc/r{first-1:02d}", first-1, pin)


def lineage_pins():
    import plan
    rows = sorted((x for x in plan.queue() if x["serie"] == "p5"), key=lambda x:x["series_position"])
    need([r["series_position"] for r in rows] == list(range(1,121)), "lineage_order")
    return [digest(pack(r)) for r in rows]


def session():
    batch = request_limits()
    need(BASE.parent.resolve() == BASE.parent and BASE.parent.stat().st_dev != Path("/").stat().st_dev,
         "evidence_mount")
    BASE.mkdir(mode=0o700, exist_ok=True)
    need(BASE.is_dir() and BASE.resolve() == BASE, "evidence_spool")
    sync_dir(BASE.parent)
    link = start_link(batch)
    import plan
    selected = plan.batch(batch["first"], batch["last"],
                          retry_sha256=link["sha256"] if batch["first"] == 1 else None)
    need(selected == p5.plan(accelerated=True)[batch["first"]-1:batch["last"]], "batch_plan")
    global ROOT
    for rank in range(batch["first"], batch["last"]+1):
        permitted(600)
        ROOT = BASE / f"r{rank:02d}"
        result, pin = one_rank(rank, batch, link)
        if not result["completed"]:
            return 2
        link = predecessor("hc/" + ROOT.name, rank, pin)
        print("HC_SEALED", rank, pin, flush=True)
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop_requested)
    try:
        sys.exit(session())
    except Exception as exc:
        print("HC_REFUSED", reason(exc), flush=True)
        sys.exit(2)
