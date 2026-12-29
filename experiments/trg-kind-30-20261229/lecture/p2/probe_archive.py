"""P2. Binary log evidence before parsing. No retry, repair, redirects or overwrites."""
import hashlib
import http.client
import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROLES = ("target", "witness", "client")
BUFSIZE = 65536


class IncompleteEvidence(ValueError):
    """Preserve all streams but never qualify a partial batch."""


def must(condition):
    if not condition:
        raise IncompleteEvidence("incomplete or inconsistent probe evidence")


def fsdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def file(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    fp = os.fdopen(fd, "wb", buffering=0)
    try:
        fsdir(path.parent)
        return fp
    except BaseException:
        fp.close()
        raise


def write(fp, block):
    view = memoryview(block)
    while view:
        count = fp.write(view)
        if not count:
            raise OSError("short evidence write")
        view = view[count:]
    os.fsync(fp.fileno())


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()+b"\n"


def save(path, data):
    with file(path) as fp:
        write(fp, canonical(data))


def digest(path):
    must(not path.is_symlink() and path.is_file())
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(BUFSIZE), b""):
            size += len(chunk)
            h.update(chunk)
    return dict(length=size, sha256=h.hexdigest())


def http_source(namespace, ids):
    """Read only the three named Pods via the existing dedicated loopback proxy."""
    def source(role, consume, state):
        pod = ids[role]["name"]
        must(all(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", s) for s in (namespace, pod)))
        conn = http.client.HTTPConnection("127.0.0.1", 18770, timeout=3)
        try:
            conn.request("GET", f"/api/v1/namespaces/{namespace}/pods/{pod}/log?container={role}")
            with conn.getresponse() as r:
                state["http"] = r.status
                state["expected"] = r.length
                # read1 preserves successive partial chunks before an abnormal close.
                while chunk := r.read1(BUFSIZE):
                    consume(chunk)
                must(r.status == 200 and r.length in (None, 0))
        finally:
            conn.close()
    return source


def capture(directory, role, source):
    path = directory / (role + ".raw")
    started = time.time_ns()
    record = dict(role=role, start_ns=started, http=None, expected=None, error=None)
    fatal = None
    with file(path) as fp:
        try:
            source(role, lambda block: write(fp, block), record)
        except BaseException as exc:
            if isinstance(exc, http.client.IncompleteRead) and exc.partial:
                write(fp, exc.partial)
            record["error"] = type(exc).__name__
            if not isinstance(exc, Exception):
                fatal = exc
        os.fsync(fp.fileno())
    record.update(end_ns=time.time_ns(), **digest(path))
    if (record["expected"] not in (None, record["length"]) or
            record["http"] != 200 or record["end_ns"] < started):
        record["error"] = record["error"] or "InvalidResponse"
    save(directory / (role + ".json"), record)
    if fatal is not None:
        raise fatal
    return record


def no_duplicate(pairs):
    must(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def nonfinite(value):
    raise IncompleteEvidence("non-finite")


def parse(raw, final):
    # No blank, partial, duplicated, non-object or non-UTF8 lines.
    rows, faults = [], []
    if not raw and final:
        faults.append(dict(line=0, byte=0, error="EmptyResponse"))
    pos = 0
    for i, line in enumerate(raw.split(b"\n"), 1):
        if pos == len(raw):
            break
        if pos+len(line) == len(raw):
            faults.append(dict(line=i, byte=pos, error="MissingTerminator"))
        try:
            item = json.loads(line.decode("utf8"), object_pairs_hook=no_duplicate, parse_constant=nonfinite)
            must(isinstance(item, dict))
            rows.append(item)
        except (ValueError, RecursionError, OverflowError) as exc:
            faults.append(dict(line=i, byte=pos, error=type(exc).__name__))
        pos += len(line)+1
    return rows, faults


def decode(directory, receipts, final):
    # Re-open after all three durable receipts have been sealed. A failed
    # transfer is never eligible for a verdict, even if its prefix parses.
    rows, errors = {}, {}
    for role in ROLES:
        info = receipts[role]
        raw = (directory / (role + ".raw")).read_bytes()
        must(info["role"] == role and len(raw) == info["length"] and
             hashlib.sha256(raw).hexdigest() == info["sha256"])
        data, faults = parse(raw, final)
        if (info["error"] or info["http"] != 200 or info["expected"] not in (None, len(raw))
                or info["end_ns"] < info["start_ns"]):
            faults.append(dict(line=0, byte=len(raw), error="TransferFailed"))
        if faults:
            errors[role] = faults
        else:
            rows[role] = data
    return rows, dict(faults=errors, decoded={k:len(v) for k,v in rows.items()})


def collect(directory, stage, source):
    """Directory is the unique, exclusively owned trial directory."""
    must(stage in ("baseline", "final") and directory == directory.resolve())
    root = directory / "probe-archive"
    root.mkdir(mode=0o700, exist_ok=True)
    must(root == root.resolve())
    fsdir(directory)
    batch = root / f"{len(list(root.iterdir())):05d}-{stage}"
    batch.mkdir(mode=0o700)
    fsdir(root)
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {k:pool.submit(capture, batch, k, source) for k in ROLES}
    # All futures have finished here, including when a peer raised.
    receipts = {k:v.result() for k,v in futures.items()}
    save(batch / "sealed.json", receipts)
    rows, report = decode(batch, receipts, stage == "final")
    save(batch / "parsed.json", report)
    must(not report["faults"])
    return rows


def inventory(directory):
    """Recovery after abrupt termination. Does not parse a single log line."""
    root = directory / "probe-archive"
    must(root == root.resolve())
    for batch in sorted(root.iterdir()):
        must(batch.is_dir() and not batch.is_symlink() and
             re.fullmatch(r"\d{5}-(?:baseline|final)", batch.name))
        for role in ROLES:
            path = batch / (role + ".raw")
            entry = dict(batch=batch.name, role=role, status="absent")
            if path.exists():
                entry.update(status="interrupted", **digest(path))
                rec = batch / (role + ".json")
                if rec.is_file() and not rec.is_symlink():
                    try:
                        data = json.loads(rec.read_bytes())
                        if (isinstance(data, dict) and data.get("role")==role and
                                all(entry[k] == data.get(k) for k in ("length","sha256"))):
                            entry.update(status="transfer_error" if data.get("error") else "recorded")
                    except ValueError:
                        pass
            yield entry


def verify(directory):
    """Reject missing batches, corrupt prefixes and disagreement with normalized files."""
    root = directory / "probe-archive"
    must(root == root.resolve())
    batches = sorted(root.iterdir())
    must(len(batches) >= 2)
    chain = []
    prefixes = {role:b"" for role in ROLES}
    expected = {"target":{"target_health"}, "witness":{"witness_health"}, "client":{"target","witness"}}
    for i,batch in enumerate(batches):
        final = i == len(batches)-1
        must(batch == batch.resolve() and batch.name == f"{i:05d}-" + ("final" if final else "baseline"))
        must({p.name for p in batch.iterdir()} ==
             {k+ext for k in ROLES for ext in (".json",".raw")} | {"sealed.json","parsed.json"})
        must(all(p.is_file() and not p.is_symlink() for p in batch.iterdir()))
        receipts = {k:json.loads((batch/(k+".json")).read_bytes()) for k in ROLES}
        must((batch/"sealed.json").read_bytes() == canonical(receipts))
        rows, report = decode(batch, receipts, final)
        must(not report["faults"] and (batch/"parsed.json").read_bytes() == canonical(report))
        for role,flows in expected.items():
            body = (batch/(role+".raw")).read_bytes()
            must(body.startswith(prefixes[role]))
            prefixes[role] = body
            counters = {flow:0 for flow in flows}
            for row in rows[role]:
                flow = row.get("flow")
                must(flow in counters and type(row.get("seq")) is int and row["seq"] == counters[flow])
                counters[flow] += 1
            if final:
                must(all(counters.values()))
        chain.append(dict(batch=batch.name, sha256=digest(batch/"sealed.json")["sha256"]))
        if final:
            for role in ROLES:
                path = directory / (role + ".jsonl")
                must(not path.is_symlink() and path.read_bytes() == b"".join(
                    json.dumps(row,separators=(",",":")).encode()+b"\n" for row in rows[role]))
    return dict(batches=len(batches), sha256=hashlib.sha256(canonical(chain)).hexdigest())
