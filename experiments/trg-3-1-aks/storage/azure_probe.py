# SPDX-License-Identifier: Apache-2.0
"""One Azure-hosted synthetic storage receipt. No Kubernetes or ARM operations."""
import json
import os
from pathlib import Path
import secrets
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blob import Fault, check, sha, stores
from collector import Attempt, expectation, local, pack, restore, scope, verify


class Inject:
    def __init__(self, real, fault):
        self.real, self.fault = real, fault

    def put(self, key, data):
        if self.fault == "offline":
            raise Fault("injected_offline")
        result = self.real.put(key, data)
        if self.fault == "lost_ack":
            check(result, "interruption_not_new")
            raise Fault("injected_lost_ack")
        return result

    def get(self, key):
        data = self.real.get(key)
        if self.fault == "damage" and key.endswith(".gz"):
            return data[:-1] + bytes([data[-1] ^ 1])
        return data


def negative(call, code):
    try:
        call()
    except Fault as e:
        check(e.code == code, "unexpected_failure")
        return
    raise Fault("not_rejected")


def exercise(base, ids, destinations, results):
    a, b, state = destinations
    # Deliberately small deterministic volume for RAM-backed testing, not sizing.
    chunks = [bytes([i]) * (65536 + i) + b"\n" for i in range(1, 4)]
    raw = b"".join(chunks)
    expected = expectation(len(chunks), len(raw), sha(raw))
    r = results["checks"]
    with Attempt(base, ids, destinations) as trial:
        key = trial.prefix + "/qualification-state.json"
        check(state.put(key, b'{"revision":1}'), "probe_not_new")
        body, etag = state.transfer(key)
        check(body == b'{"revision":1}', "first_state")
        state.compare_and_set(key, etag, b'{"revision":2}')
        negative(lambda: state.compare_and_set(key, etag, b'{"revision":3}'), "stale_state")
        check(state.get(key) == b'{"revision":2}', "state_changed")
        r.append("state_compare_and_set")
        for seq, payload in enumerate(chunks, 1):
            check(trial.add(seq, payload), "probe_duplicate")
        check(not trial.add(1, chunks[0]), "repeated")
        negative(lambda: trial.add(1, b"different"), "duplicate_conflict")
        r.append("duplicate")
    for failure in ("offline", "lost_ack"):
        with Attempt(base, ids, (a, Inject(b, failure), state)) as trial:
            negative(trial.flush, "injected_" + failure)
            check(len(list(trial.queue.glob("*.gz"))) == len(chunks) and not any(trial.verified.iterdir()),
                  "early_release")
            r.append("injected_" + failure)
    with Attempt(base, ids, (a, Inject(b, "damage"), state)) as trial:
        negative(trial.flush, "different_remote_bytes")
        check(len(list(trial.queue.glob("*.gz"))) == len(chunks), "early_release")
        r.append("injected_read_corruption")
    with Attempt(base, ids, destinations) as trial:
        pin = trial.seal(expected)
        check(not any(trial.queue.iterdir()), "queue")
        check(len(list(trial.verified.iterdir())) == len(chunks), "receipt_count")
        prefix = trial.prefix
        r.append("reopen_and_complete")
    with Attempt(base, ids, destinations) as trial:
        check(trial.count == len(chunks) and trial.last != "0" * 64, "reopen")
    # This operation must never overwrite. The deliberately mismatched request
    # targets a disposable synthetic challenge, never a campaign object.
    test_key = prefix + "/challenge.bin"
    check(a.put(test_key, b"canary") and not a.put(test_key, b"other") and a.get(test_key) == b"canary",
          "create_only")
    r.append("if_none_match")
    check(verify(a, ids, pin) == verify(b, ids, pin) == expected, "replica_mismatch")
    r.append("double_read")
    check(restore(b, ids, pin, base / "restore-b") == expected, "restored_stream")
    r.append("restore_b")
    results.update(manifest_sha256=pin, stream=expected, same_feed_twice=True, restoration_only_from_b=True)


def memory_root():
    root = Path("/dev/shm")
    check(root.is_dir() and not root.is_symlink() and root.is_mount(), "tmpfs")
    check(any(line.split()[4] == str(root) and " - tmpfs " in line
              for line in Path("/proc/self/mountinfo").read_text().splitlines()), "tmpfs")
    st = os.statvfs(root)
    check(st.f_bavail * st.f_frsize >= 8 * 1024**2, "tmpfs_space")
    return root


def main():
    os.umask(0o077)
    result = dict(schema="trg.aks.probe/1", scope="synthetic_only", passed=False,
                  checks=[], start_utc_ns=time.time_ns())
    try:
        check(len(sys.argv) == 2, "output_argument")
        out = Path(sys.argv[1])
        check(out.is_absolute() and out.parent.is_dir() and not out.exists() and not out.is_symlink(),
              "output_not_new")
        mode = os.environ.get("TRG_IDENTITY", "aca" if os.environ.get("IDENTITY_ENDPOINT") else "aci")
        check(mode in ("wi", "aci", "aca"), "identity_mode")
        peers = stores(mode)
        nonce = "p-" + secrets.token_hex(10)
        ids = scope(os.environ.get("TRG_CAMPAIGN", "qualification"), os.environ.get("TRG_VERSION", "v1"),
                    "storage-checks", "double-copy", nonce)
        result.update(attempt=nonce, identity=mode, stats=[peer.stats for peer in peers])
        base = memory_root() / nonce
        base.mkdir(mode=0o700)
        exercise(base, ids, peers, result)
        result.update(passed=True, tls_min="1.2", sse_headers_verified=True)
    except Fault as e:
        result["reason"] = e.code
    except Exception:
        result["reason"] = "unexpected"
    result["end_utc_ns"] = time.time_ns()
    try:
        with out.open("xb") as f:
            f.write(pack(result) + b"\n")
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        result.update(passed=False, reason="receipt_not_saved")
    print(pack(result).decode("ascii"), flush=True)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
