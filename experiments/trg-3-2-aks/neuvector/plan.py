"""Proposed order only. This file authorizes no installation or acquisition."""
from pathlib import Path
import hashlib
import json
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.parents[1] / "trg-3-1-ebpf-enforcement" / "lecture" / "verifier"
PINS = {
    "probe.py": "dc16b986378164cb33080a24e90dde45dc6aae34f0bf7f2c9dc799ef7d69f616",
    "evidence.py": "4c9e42223888cc181bf7da68313a953eac26c8dffe416bac009af111e1ddb7bf",
    "verify.py": "c6c8f73715eabd517530869a1aa0e61d4ccec7df55535c42da504849ae1871b2",
}
TARGET_NS = "trg31-hc-a"
PEER_NS = "trg31-hc-u"
S, EPS = 10**9, 5_000_000
PROFILE = dict(protocol="proposal-nv32-1", tcp_ipv4=8080, main_s=80, revoke_s=10,
               replacement_s=80, restore_s=60, period_ms=250, tolerated_ms=50, timeout_ms=180,
               baseline_min=5, stable_min=5, stable_ms=1000, clock_ns=EPS, sensors=PINS,
               target_namespace=TARGET_NS, controls_namespace=PEER_NS,
               recovery_run=5,recovery_horizon_s=15,stable_horizon_s=1,
               clock_preflight_s=120,clock_step_ms=250,offset_count_per_side=12,
               observer_period_ms=500,cost_period_ms=1000)
ENGINES = ("TRG32", "NeuVector")


def require(ok, code):
    if not ok:
        raise ValueError(code)


def pack(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, sort_keys=True,
                      allow_nan=False).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(xs):
        require(len(xs) == len(dict(xs)), "duplicate_key")
        return dict(xs)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda _: require(False, "constant"))


def positions():
    # Every placement x target worker has two pairs in opposite orders.
    cases = (("intra", 0), ("inter", 1), ("inter", 0), ("intra", 1))
    out = []
    for i, (placement, worker) in enumerate(cases + cases[::-1]):
        order = ENGINES if i % 2 == 0 else ENGINES[::-1]
        for j, arm in enumerate(order):
            out.append(dict(id=f"nv32-{i+1:02d}-{j+1}", pair=i+1, order=j+1, arm=arm,
                            placement=placement, target_node=worker, witness_node=worker,
                            client_node=worker if placement=="intra" else 1-worker))
    return out


def plan():
    return dict(status="PROPOSED", profile=PROFILE, positions=positions())


def source(name):
    data = (OLD/name).read_bytes().replace(b"\r\n", b"\n")
    require(sha(data) == PINS[name], "source_drift")
    return data.decode("utf-8")


if __name__ == "__main__":
    for key in PINS:
        source(key)
    sys.stdout.buffer.write(pack(plan())+b"\n")
