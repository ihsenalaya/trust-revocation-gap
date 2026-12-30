# SPDX-License-Identifier: Apache-2.0
"""Single ACR build step. The parent suite owns issuance, ordering and TLS."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

PARENT = "19d3b7bb60a951c29bf20e89963715da3588b602"
SOURCE = ("https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/" +
          PARENT + "/experiments/trg-3-1-ingressnightmare-blue-green/")
MANIFEST = "08ea993e34e8e4f3a3e93ec9815d356b1fd520cf503334d92e3ed3c961eec6e1"
NAMES = ("bench.py", "generator.py", "serve.py", "spec.py", "suite.py", "verify.py")
MODES = {"blue": 110, "green": 110, "fault": 10, "switch": 110}
SCOPE = "loopback-relays-no-kubernetes"
MIB = 1024**2
ANALYSIS = Path("/work/bgimage/analysis")
SHM = Path("/dev/shm")
HASH = lambda b: sha256(b).hexdigest()


def emit(event, **data):
    print("BGTRAFFIC", json.dumps(dict(event=event, **data), allow_nan=False,
                                   sort_keys=True, separators=(",", ":")), flush=True)


class Refusal(Exception):
    pass


def require(test, reason):
    if not test:
        raise Refusal(reason)


class Strict(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def read_source(name, expected):
    for attempt in range(3):
        try:
            opener = urllib.request.build_opener(Strict())
            with opener.open(SOURCE + name, timeout=12) as res:
                raw = res.read(262145)
                require(res.status == 200 and len(raw) <= 262144 and HASH(raw) == expected,
                        "source_digest")
            return raw
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == 2:
                raise Refusal("source_unavailable")
            time.sleep(1 + attempt)


def sources(target):
    raw = read_source("plans/local.sha256", MANIFEST)
    wanted = {}
    for line in raw.decode("ascii").splitlines():
        digest, _, name = line.partition("  ")
        if name in {"traffic/" + n for n in NAMES}:
            require(name not in wanted and re.fullmatch("[0-9a-f]{64}", digest), "source_list")
            wanted[name] = digest
    require(len(wanted) == len(NAMES), "source_coverage")
    with ThreadPoolExecutor(max_workers=3) as pool:
        items = list(pool.map(lambda n: read_source("traffic/" + n, wanted["traffic/" + n]), NAMES))
    target.mkdir(mode=0o700, parents=True)
    for name, body in zip(NAMES, items):
        files = [target / name]
        if name in ("spec.py", "generator.py", "verify.py"):
            files.append(Path("/opt/parent") / name)
        for file in files:
            with file.open("xb") as out:
                out.write(body)
            file.chmod(0o400)
            require(HASH(file.read_bytes()) == wanted["traffic/" + name], "source_copy")
    emit("sources", commit=PARENT, manifest_sha256=MANIFEST, sources=wanted,
         checker_sha256=HASH(Path(__file__).read_bytes()),
         continuity_sha256=HASH((ANALYSIS / "continuity.py").read_bytes()),
         tests_sha256=HASH((ANALYSIS / "test_continuity.py").read_bytes()))


def child(cwd, scratch, budget, *args):
    env = dict(PATH="/usr/local/bin:/usr/bin:/bin", HOME=str(scratch), TMPDIR=str(scratch),
               LC_ALL="C.UTF-8")
    with subprocess.Popen([sys.executable, "-I", "-B", "-S", *map(str, args)],
                          cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=budget)
            return proc.returncode, output
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            return 124, b""


def reasons(report):
    # Continuity may suffix a gap with an individual request. Keep categories only.
    labels = set()
    for key in ("problems", "violations", "gaps"):
        for tag in report.get(key, []):
            value = tag.partition(":")[0]
            labels.add(value if re.fullmatch("[a-zA-Z_]{1,70}", value) else "other")
    cause = report.get("cause")
    if cause:
        labels.add(cause if re.fullmatch("[a-zA-Z_]{1,60}", cause) else "other")
    return labels


def condition(root, mode, registry, analysis):
    seconds = MODES[mode]
    result = dict(mode=mode, planned_s=seconds, main_planned=4*seconds, witness_planned=seconds,
                  main_ok=None, witness_ok=None, long_beats=None, p99_scheduled_ms=None,
                  p99_request_ms=None, pins_sha256=None, summary_sha256=None)
    summary = root / "results" / mode / "summary.json"
    records = [r for r in registry if r["mode"] == mode]
    report = analysis.get("attempts", {}).get(mode, {})
    result["continuity"] = report.get("verdict", "INCONCLUSIVE")
    labels = reasons(report)
    native = {}
    if summary.is_file():
        raw = summary.read_bytes()
        result["summary_sha256"] = HASH(raw)
        native = json.loads(raw)
        labels.update(reasons(native))
    expected = "detected" if mode == "fault" else "passed"
    result["native"] = native.get("verdict", "unavailable")
    if not records:
        labels.add("not_run")
    elif [r["event"] for r in records] != ["start", "end", "replay"]:
        labels.add("incomplete")
    else:
        status = records[1]["status"]
        if status != 0:
            labels.add("bench_failed")
        if records[2]["status"] != 0:
            labels.add("replay_failed")
        seal = records[1].get("seal")
        if isinstance(seal, str) and re.fullmatch(r"[a-f0-9]{64}", seal):
            result["pins_sha256"] = seal
        if not seal or seal != native.get("pins_sha256"):
            labels.add("unverified_seal")
    if native.get("scope") != SCOPE or native.get("mode") != mode or not native.get("externally_matched"):
        labels.add("unverified_scope")
    if result["native"] != expected:
        labels.add("native_verdict")
    if result["continuity"] != "PASS":
        labels.add("continuity_verdict")
    for field in ("main_ok", "witness_ok", "long_beats", "max_gap_ns", "gaps_gt_500ms",
                  "clients", "keep_connections"):
        result[field] = native.get(field)
    stats = native.get("stats", {})
    for label in ("scheduled", "request"):
        result["p99_" + label + "_ms"] = stats.get("main", {}).get(label, {}).get("p99_ms")
    result["route_counts"] = {k: stats.get(k, {}).get("count") for k in ("blue", "green")}
    result["expected_http_400"] = int(mode == "fault")
    if (native.get("duration_s") != seconds or native.get("main") != 4*seconds or
            native.get("main_ok") != 4*seconds or native.get("witness") != seconds or
            native.get("witness_ok") != seconds - int(mode == "fault") or
            native.get("long_beats") != (0 if mode == "fault" else 49) or
            any(result["p99_" + k + "_ms"] is None for k in ("scheduled", "request"))):
        labels.add("missing_or_unexpected_counts")
    if report.get("main"):
        result["emitted"] = report["main"].get("emitted")
        result["first_attempts"] = report["main"].get("outcomes")
    emit("condition", **result, cause=sorted(labels) or ["expected_http_400" if mode == "fault" else "ok"])
    return not labels


def run(work, scratch):
    frozen = work / "parent" / "traffic"
    sources(frozen)
    code, output = child(Path("/work"), scratch, 90, "bgimage/analysis/test_continuity.py", "-v")
    hits = re.search(rb"Ran ([0-9]+) tests? in ", output)
    count = int(hits.group(1)) if hits else 0
    ok = code == 0 and count > 0 and output.rstrip().endswith(b"OK")
    emit("tests", count=count, status=code, cause="ok" if ok else "continuity_tests_failed")
    require(ok, "continuity_tests_failed")
    require(shutil.disk_usage(scratch).free >= 128*MIB, "space_before_suite")
    root, dest = scratch / "suite", scratch / "independent"
    emit("start", scope=SCOPE, planned_s=sum(MODES.values()), storage="shm" if scratch == work else "temporary",
         order=list(MODES), in_matrix=False)
    code, _ = child(work, scratch, 440, frozen / "suite.py", root)
    sequence = root / "sequence.jsonl"
    raw = sequence.read_bytes() if sequence.is_file() else b""
    seal = HASH(raw) if raw else None
    rows = []
    for line in raw.splitlines(keepends=True):
        if line.endswith(b"\n"):
            rows.append(json.loads(line))
    analysis, replay, digest = {}, None, None
    if seal:
        replay, _ = child(work, scratch, 45, ANALYSIS / "continuity.py", "suite", root,
                          seal, dest, "--verifier", frozen / "verify.py")
        path = dest / "continuity.json"
        if path.is_file():
            report = path.read_bytes()
            analysis, digest = json.loads(report), HASH(report)
    labels = reasons(analysis)
    if code != 0:
        labels.add("suite_timeout" if code == 124 else "suite_failed")
    if not seal:
        labels.add("missing_sequence")
    if (replay != 0 or analysis.get("verdict") != "PASS" or analysis.get("scope") != SCOPE or
            analysis.get("not_in_main") is not True):
        labels.add("continuity_unconfirmed")
    outcomes = [condition(root, mode, rows, analysis) for mode in MODES]
    if not all(outcomes):
        labels.add("conditions")
    return dict(status=code, continuity_status=replay, continuity=analysis.get("verdict", "INCONCLUSIVE"),
                verdict="UNCONFIRMED" if labels else "PASS", cause=sorted(labels) or ["ok"],
                sequence_sha256=seal, continuity_sha256=digest, in_matrix=False)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and
            os.getuid() == 65532 and Path("/usr/bin/openssl").is_file(), "environment")
    require(shutil.disk_usage(SHM).free >= 2*MIB, "shared_memory")
    with tempfile.TemporaryDirectory(dir=SHM) as folder:
        work = Path(folder)
        if shutil.disk_usage(work).free >= 132*MIB:
            report = run(work, work)
        else:
            require(shutil.disk_usage("/tmp").free >= 132*MIB, "scratch_capacity")
            with tempfile.TemporaryDirectory(dir="/tmp") as scratch:
                report = run(work, Path(scratch))
    # No success emitted until both temporary directories are gone.
    emit("summary", **report)
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refusal as error:
        emit("summary", verdict="INCONCLUSIVE", cause=[str(error)], in_matrix=False)
        sys.exit(2)
    except Exception:
        emit("summary", verdict="INCONCLUSIVE", cause=["internal_or_storage"], in_matrix=False)
        sys.exit(2)
