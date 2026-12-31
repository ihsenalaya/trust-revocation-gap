"""Replay both archived copies against the pinned 3.2 confirmation reader."""
from hashlib import sha256
import hashlib
from pathlib import Path
import json
import re
import types

ROOT=Path(__file__).parent.resolve()
RETRY=ROOT.parent/"confirmation"
MODULE_PINS={
 "mount_cpu.py":"3db9b227b429e4b9b9d5908a99ba20bf8825c92fe15fe46d8216b202e7b31175",
 "wave.py":"280928602945e5fd357b64c59b7e55a9473edb46aac5f5ce7c29323001061734",
 "dual.py":"5c4989ab618b4074b9daa170c84b11e6e654fb99ece359a3b9e674c2162c2d58",
}
PROFILE="AKS-3.2-P3-B-cpu"
BASE_OP="4ec8443d7666ed3b0df0b0c38236fa6a0e0b310f852a24a2ef6a9016b2b6286b"
BASE_IMAGE="sha256:c10bcd819692d78fa0a85b1d1648219ec659f0298355e4db551d4050fbb6591f"
BASELINE={
  15:"47e85fd94ef848ad726ce936450b3c42ce04b210bb022e739a51d85ed3dc6b4e",
  17:"130b09ec5e0567b5a8f0049eeb5a68da2774dc5ae3569e4aa518d9605dc5c0aa",
}


def pinned(path,digest):
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=digest:raise ValueError("unapproved "+path.name)
    return raw.decode()


def parent():
    pinned(RETRY/"build.json","e4dc7b5d8cc1a0096b2e103641b842958b987a2f0243fbc8b9fcbc7990f3e382")
    pinned(RETRY/"mount.py","ce2efde7268e17f4b7db01d54584dc45dbf5548e15bf040c1dae90bebb0332c7")
    pinned(ROOT/"mount_cpu.py",MODULE_PINS["mount_cpu.py"])
    src=pinned(RETRY/"confirm.py","f2a64524ad28e4bd6258b3710f1d34e1517f4eb69f4bc1762e0c927d03b44d0e")
    for a,b in (
        ('"d32p3r"','"d32p3cpu"'),
        ('control="P3-32R"','control="P3-32CPU"'),
        ('AKS-3.2-P3-B-confirmation',PROFILE)):
        if src.count(a)!=1: raise ValueError("reader drift")
        src=src.replace(a,b)
    mod=types.ModuleType("p3_cpu_reader")
    mod.__file__=str(RETRY/"confirm.py")
    exec(compile(src,"cpu_reader","exec"),mod.__dict__)
    mod.MODULES.update(MODULE_PINS)
    return mod


base=parent()
MODULES=base.MODULES
S,EPS=base.S,base.EPS
PUBLIC=base.PUBLIC
CHANNEL,CM,transport=base.CHANNEL,base.CM,base.transport
schedule,snapshots=base.schedule,base.snapshots
report,terminal_cancel,individual=base.report,base.terminal_cancel,base.individual
need=base.need


def _reader(aks_root,build):
    need(build["operator"]==BASE_OP and build["image"]!=BASE_IMAGE,"wrong image")
    return base._reader(aks_root,build)


def reader(aks_root):
    return _reader(aks_root,json.loads((ROOT/"build.json").read_bytes()))


def timing(m,left,right,unit,attempt=1):
    out=base.timing(m,left,right,unit,attempt)
    need(out["profile"]==PROFILE and m.tag(out["rank"],attempt).startswith("d32p3cpu/"),"scope")
    return out


def aggregate(out):
    need(out["profile"]==PROFILE and out["operator_sha256"]==BASE_OP and
         out["image_digest"]==json.loads((ROOT/"build.json").read_bytes())["image"],"source")
    return base.aggregate(out)


def comparison(out):
    """Use only the two pre-specified matching rank comparisons."""
    import math
    record=aggregate(out)
    rank=record["rank"]
    ref=json.loads(pinned(ROOT.parents[1]/"results/retry"/f"rank{rank}.json",BASELINE[rank]))
    need(ref["profile"]=="AKS-3.2-P3-B-confirmation" and ref["image_digest"]==BASE_IMAGE and
         ref["operator_sha256"]==record["operator_sha256"]==BASE_OP and
         all(ref[k]==record[k] for k in ("rank","unit","size","workers","previous_sha256","valid_at_barrier"))
         and all(ref[k] is True for k in ("scientific_replay","verified_backup","cleanup_reported"))
         and ref["result_sha256"]!=record["result_sha256"],"different cells")
    fields=("cpu_seconds","peak_rss","first_ns","convergence_ns","latest_confirmation_ns",
            "queue_max_ns","transport_requests")
    delta={}
    for k in fields:
        a,b=ref[k],record[k]
        if a is None or b is None:
            delta[k]=None
        else:
            need(all(type(v) in (float,int) and math.isfinite(v) and v>=0 for v in (a,b)),"metric")
            delta[k]=b-a
    checks=("operations_fully_confirmed","both_by_60_proven","list597_both_by_60","individual_both_by_60","stable")
    if any(v is None for v in delta.values()):
        label="incomplete"
    elif not all(record[k] is True for k in checks) or record["api_gaps_per_wave"]!=0:
        label="coverage_not_proven"
    elif delta["cpu_seconds"]>=0:
        label="no_cpu_reduction"
    elif delta["peak_rss"]>0 or delta["convergence_ns"]>0 or delta["latest_confirmation_ns"]>0:
        label="cpu_tradeoff"
    else:
        label="cpu_lower_no_observed_cost"
    return dict(rank=rank,unit=record["unit"],operator_sha256=BASE_OP,
                reference_result_sha256=ref["result_sha256"],result_sha256=record["result_sha256"],
                reference={k:ref[k] for k in fields},measured={k:record[k] for k in fields},
                delta=delta,by_horizon=record["by_horizon"],reference_by_horizon=ref["by_horizon"],
                verdict=label,checks={k:record[k] for k in checks})
