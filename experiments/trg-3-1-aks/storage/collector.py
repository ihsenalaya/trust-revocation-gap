# SPDX-License-Identifier: Apache-2.0
"""A single attempt, content journal, double remote commit, bounded restoration."""
import fcntl
import gzip
import zlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blob import Fault, MAX, check, sha, slug

CHUNK = 4 << 20
ZERO = "0" * 64
LIMIT = 9_999_999
SCHEMA = "trg.aks.segments/1"


def pack(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def unpack(data):
    try:
        obj = json.loads(data)
        check(isinstance(obj, dict) and data == pack(obj), "json_shape")
        return obj
    except (ValueError, RecursionError):
        raise Fault("json_shape") from None


def scope(campaign, version, block, trial, attempt):
    return dict(campaign=slug(campaign), version=slug(version), block=slug(block),
                trial=slug(trial), attempt=slug(attempt))


def path_for(ids):
    names = ("campaign", "version", "block", "trial", "attempt")
    check(set(ids) == set(names), "scope")
    return "trg/v1/" + "/".join(slug(ids[k]) for k in names)


def strict_count(n):
    check(type(n) is int and 0 < n <= LIMIT, "sequence")
    return f"{n:08d}"


def durable(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def folder(p):
    p.mkdir(mode=0o700, exist_ok=True)
    check(p.is_dir() and not p.is_symlink(), "unsafe_directory")
    durable(p.parent)
    return p


def local(p, data):
    """fsync and hard-link to an exclusive name. Unpublished partial files survive a crash."""
    if p.exists():
        check(p.is_file() and not p.is_symlink() and p.read_bytes() == data, "local_conflict")
        return
    work = p.with_name(".part-" + secrets.token_hex(10))
    with work.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.link(work, p)
    durable(p.parent)
    work.unlink()  # only this second name of the same durable inode
    durable(p.parent)


def put_verify(replica, key, data):
    replica.put(key, data)  # Exists may be a lost response. Byte equality is still mandatory.
    check(replica.get(key) == data, "different_remote_bytes")


def record(ids, n, prev, raw, encoded):
    return dict(schema=SCHEMA, ids=ids, seq=n, previous=prev, plain_bytes=len(raw),
                plain_sha256=sha(raw), bytes=len(encoded), sha256=sha(encoded))


def decode(encoded):
    check(0 < len(encoded) <= MAX, "invalid_size")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(encoded)) as f:
            data = f.read(CHUNK + 1)
    except (OSError, EOFError, ValueError, zlib.error):
        raise Fault("compression") from None
    check(0 < len(data) <= CHUNK, "decompression_limit")
    return data


def expectation(count, size, checksum):
    strict_count(count)
    check(type(size) is int and count <= size <= CHUNK * count and
          re.fullmatch("[a-f0-9]{64}", checksum), "expectation")
    return dict(count=count, bytes=size, sha256=checksum)


def manifest(ids, expected, last):
    return pack(dict(schema=SCHEMA, ids=ids, complete=True, stream=expected, journal_sha256=last))


def verify(replica, ids, pin, consume=None):
    """Read from precisely one account. Supply the trusted final manifest digest separately."""
    prefix = path_for(ids)
    data = replica.get(prefix + "/manifest.json")
    check(sha(data) == pin, "manifest_pin")
    doc = unpack(data)
    exp = doc["stream"]
    expected = expectation(exp["count"], exp["bytes"], exp["sha256"])
    check(data == manifest(ids, expected, doc["journal_sha256"]), "manifest_shape")
    total, previous, h = 0, ZERO, hashlib.sha256()
    for seq in range(1, exp["count"] + 1):
        key = strict_count(seq)
        line = replica.get(prefix + "/journal/" + key + ".json")
        payload = replica.get(prefix + "/segments/" + key + ".gz")
        raw = decode(payload)
        check(line == pack(record(ids, seq, previous, raw, payload)), "journal_mismatch")
        previous = sha(line)
        total += len(raw)
        h.update(raw)
        if consume is not None:
            consume(seq, raw)
    check(previous == doc["journal_sha256"] and total == exp["bytes"] and h.hexdigest() == exp["sha256"],
          "stream_mismatch")
    return expected


def restore(replica, ids, pin, destination):
    """New directory only, on a dedicated volume already verified by the caller."""
    prefix = path_for(ids)
    data = replica.get(prefix + "/manifest.json")
    check(sha(data) == pin, "manifest_pin")
    exp = unpack(data)["stream"]
    expectation(exp["count"], exp["bytes"], exp["sha256"])
    room = os.statvfs(destination.parent)
    need = exp["bytes"] + (exp["count"] + 16) * room.f_frsize
    check(room.f_bavail * room.f_frsize - need >= room.f_blocks * room.f_frsize // 4
          and room.f_favail - exp["count"] - 16 >= room.f_files // 4, "destination_capacity")
    destination.mkdir(mode=0o700)
    durable(destination.parent)

    def save(n, raw):
        st = os.statvfs(destination)
        check(st.f_bavail * st.f_frsize - len(raw) >= st.f_blocks * st.f_frsize // 4
              and st.f_favail > st.f_files // 4, "destination_changed")
        local(destination / strict_count(n), raw)

    result = verify(replica, ids, pin, save)
    h = hashlib.sha256()
    for n in range(1, result["count"] + 1):
        h.update((destination / strict_count(n)).read_bytes())
    check(h.hexdigest() == result["sha256"], "restore_readback")
    local(destination / "VERIFIED.json", pack(dict(pin=pin, stream=result)))
    return result

class Attempt:
    """One writer per mounted PVC and logical attempt. IDs may never be recycled."""

    def __init__(self, base, ids, stores):
        self.ids = dict(ids)
        self.prefix = path_for(ids)
        self.stores = stores
        check(len(stores) == 3 and stores[0] is not stores[1], "replica_set")
        root = Path(base)
        check(root.is_dir() and not root.is_symlink(), "root")
        for part in self.prefix.split("/"):
            root = folder(root / part)
        self.root = root
        self.queue = folder(root / "segments")
        self.log = folder(root / "journal")
        self.verified = folder(root / "verified")

    def __enter__(self):
        self.lock = (self.root / "writer.lock").open("a+b")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.recover()
        except BaseException:
            self.lock.close()
            raise
        return self

    def __exit__(self, *exc):
        self.lock.close()

    def recover(self):
        self.count, self.total, self.last = 0, 0, ZERO
        for seq, f in enumerate(sorted(self.log.glob("*.json")), 1):
            check(f.name == strict_count(seq) + ".json" and not f.is_symlink(), "journal_gap")
            raw = f.read_bytes()
            r = unpack(raw)
            check(r["seq"] == seq and r["previous"] == self.last and r["schema"] == SCHEMA
                  and r["ids"] == self.ids, "journal_chain")
            name = strict_count(seq)
            rec = self.verified / name
            segment = self.queue / (name + ".gz")
            if rec.exists():
                check(rec.read_bytes() == sha(raw).encode(), "receipt_conflict")
            else:
                check(segment.is_file(), "unaccounted_segment")
            self.count, self.total, self.last = seq, self.total + r["plain_bytes"], sha(raw)
        for f in sorted(self.queue.glob("*.gz")):
            n = int(f.stem)
            check(f.name == strict_count(n) + ".gz" and not f.is_symlink(), "spool_name")
            if n > self.count:
                check(n == self.count + 1 and not (self.root / "manifest.json").exists(), "orphan")
                payload = f.read_bytes()
                self._journal(n, decode(payload), payload)

    def _journal(self, n, raw, encoded):
        line = pack(record(self.ids, n, self.last, raw, encoded))
        local(self.log / (strict_count(n) + ".json"), line)
        self.count, self.total, self.last = n, self.total + len(raw), sha(line)

    def add(self, n, raw):
        name = strict_count(n)
        check(0 < len(raw) <= CHUNK and isinstance(raw, bytes), "chunk")
        if n <= self.count:
            old = unpack((self.log / (name + ".json")).read_bytes())
            check(old["plain_sha256"] == sha(raw) and old["plain_bytes"] == len(raw), "duplicate_conflict")
            return False
        check(n == self.count + 1 and not (self.root / "manifest.json").exists(), "out_of_order")
        payload = gzip.compress(raw, compresslevel=5, mtime=0)
        local(self.queue / (name + ".gz"), payload)
        self._journal(n, raw, payload)
        return True

    def flush(self, limit=None, upto=None):
        released = 0
        for f in sorted(self.queue.glob("*.gz")):
            if upto is not None and int(f.stem) > upto:
                continue
            if limit is not None and released >= limit:
                break
            name = strict_count(int(f.stem))
            payload = f.read_bytes()
            line = (self.log / (name + ".json")).read_bytes()
            entry = unpack(line)
            check(sha(payload) == entry["sha256"] and sha(decode(payload)) == entry["plain_sha256"],
                  "local_corruption")
            failures = []
            for replica in self.stores[:2]:
                try:
                    put_verify(replica, self.prefix + "/segments/" + f.name, payload)
                    put_verify(replica, self.prefix + "/journal/" + name + ".json", line)
                except Fault as e:
                    failures.append(e)
            if failures:
                raise failures[0]
            local(self.verified / name, sha(line).encode())
            # No purge. This sole expendable copy is released only after both full readbacks.
            f.unlink()
            durable(self.queue)
            released += len(payload)
        return released

    def seal(self, expected):
        check(not (self.root / "incomplete.json").exists(), "interrupted")
        wanted = expectation(expected["count"], expected["bytes"], expected["sha256"])
        check(expected == wanted and self.count == wanted["count"] and self.total == wanted["bytes"],
              "unexpected_total")
        self.flush()
        body = manifest(self.ids, expected, self.last)
        pin = sha(body)
        for replica in self.stores[:2]:
            # Prove feed digest and sequence before publishing a final manifest.
            h = hashlib.sha256()
            for n in range(1, self.count + 1):
                name = strict_count(n)
                row = (self.log / (name + ".json")).read_bytes()
                value = replica.get(self.prefix + "/segments/" + name + ".gz")
                check(row == replica.get(self.prefix + "/journal/" + name + ".json")
                      and unpack(row)["sha256"] == sha(value), "remote_corruption")
                h.update(decode(value))
            check(h.hexdigest() == expected["sha256"], "expected_stream")
        for replica in self.stores[:2]:
            put_verify(replica, self.prefix + "/manifest.json", body)
            verify(replica, self.ids, pin)
        put_verify(self.stores[2], self.prefix + "/commit.json",
                   pack(dict(schema=SCHEMA, ids=self.ids, manifest_sha256=pin, replicas=2)))
        local(self.root / "manifest.json", body)
        return pin

    def interrupt(self, code):
        local(self.root / "incomplete.json",
              pack(dict(ids=self.ids, status="incomplete", last=self.count, reason=slug(code))))

