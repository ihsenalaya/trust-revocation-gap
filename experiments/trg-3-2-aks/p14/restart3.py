"""Second instrumental retry. Join the original clock reader before evaluation."""
import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import restart as v1
import restart2 as v2

UNIT,IMAGE,BINARY=v2.UNIT,v2.IMAGE,v2.BINARY
STRATUM="p1432-restart-replay-v3"
ATTEMPT="v32restart03"
PREVIOUS="v32restart02"
V2_RAW="778219c1cd3034d7fa0673f73c93b7b7c0a9840ba7646b5cbc87441b5d4f3aaf"
V2_RESULT="c68fb8cbe90b0cbcb662fa928ccd1c394132d945737c7c7a170a22b32d5a7690"
r,need,sha=v1.r,v1.need,v1.sha


def identity(unit,attempt,image,binary,retry):
    v1.identity(unit,attempt,image,binary,retry)
    need(attempt==ATTEMPT and retry==PREVIOUS,"unauthorized-retry")


CLOCK=r'''
def join_clock(t):
    data=t.data
    series=data["controller_clock"]
    meta=data["clock_join"]=dict(before=stamp())
    t.closing.set()
    # A worker already waiting for its due time must finish the original
    # append. Preserve the prefix, its length and its full extent separately.
    prefix=series[:]
    meta.update(split=stamp(),prefix_count=len(prefix),prefix_sha256=sha(pack(prefix)))
    t.clock_task.join(timeout=2)
    meta.update(joined=stamp(),alive=t.clock_task.is_alive(),done=getattr(t,"clock_done",None))
    need(not meta["alive"] and meta["done"] is not None,"clock-join")
    need(len(series)-len(prefix) in (0,1) and series[:len(prefix)]==prefix,"clock-prefix")
    meta.update(count=len(series),sha256=sha(pack(series)),
                prefix_span_ns=clocks(dict(data,controller_clock=prefix),True)[0],
                full_span_ns=clocks(data,True)[0])
'''


def code(lib,binary):
    files=v2.code(lib,binary)
    src=files["collect.py"]
    need(sha(src.encode())=="4d8c9e8f0cb3a4cbf23a885e333735b6811d081d10641227a0b27ea4a217d407","v2-collector")
    for old,new in [
        ("RESTART_PREVIOUS="+repr((v2.PREVIOUS,v2.V1_RAW,v2.V1_RESULT)),
         "RESTART_PREVIOUS="+repr((PREVIOUS,V2_RAW,V2_RESULT))),
        ("class Trial:",CLOCK+"\n\nclass Trial:"),
        ("        threading.Thread(target=self.clock,daemon=True).start()",
         "        self.clock_task=threading.Thread(target=self.clock,daemon=True)\n        self.clock_task.start()"),
        ("            self.data[\"controller_clock\"].append(stamp())\n            due+=PERIOD",
         "            self.data[\"controller_clock\"].append(stamp())\n            due+=PERIOD\n        self.clock_done=stamp()"),
        ("        self.closing.set()\n        clocks(data,True)\n        data[\"terminal32\"]=snapshot32(self)",
         "        join_clock(self)\n        data[\"terminal32\"]=snapshot32(self)"),
        ("        trial.closing.set()\n        if trial.proc is not None:",
         "        trial.closing.set()\n        if getattr(trial,'clock_task',None) is not None and trial.clock_task.is_alive():\n"
         "            trial.clock_task.join(timeout=2)\n        if trial.proc is not None:")]:
        src=lib.replace_once(src,old,new)
    compile(src,"collect.py","exec")
    files["collect.py"]=src
    return files


def clock_proof(old,d,result):
    series=d["controller_clock"]
    meta=d["clock_join"]
    n=meta["prefix_count"]
    need(type(n) is int and n>=481 and len(series)==meta["count"] and len(series)-n in (0,1)
         and meta["alive"] is False,"clock-join")
    prefix=series[:n]
    need(sha(v1.pack(prefix))==meta["prefix_sha256"] and sha(v1.pack(series))==meta["sha256"],
         "clock-identity")
    before,split,done,joined=(meta[k] for k in ("before","split","done","joined"))
    offsets=[]
    for p in (before,split,done,joined,series[-1],d["terminal32"][0]["before"]):
        utc=v1.base.point(p)
        offsets.extend((utc-p[0],utc-p[2]))
    need(before[2]<=split[0]<=split[2]<=joined[0] and before[2]<=done[0]<=done[2]<=joined[0]
         and prefix[-1][2]<=split[0] and series[-1][2]<=done[0]
         and joined[2]<=d["terminal32"][0]["before"][0] and max(offsets)-min(offsets)<=v1.NEAR,
         "clock-bounds")
    need(all(a[2]<=b[0] for a,b in zip(series,series[1:])),"clock-order")
    small=old.clock(prefix)
    final=old.clock(series)
    need(small==meta["prefix_span_ns"] and small<=final==meta["full_span_ns"]==result["clock_range_ns"][0],
         "clock-results")
    return dict(clock_joined=True,clock_prefix_count=n,clock_count=len(series),
                clock_prefix_span_ns=small,clock_complete_span_ns=final,clock_tail_count=len(series)-n)


# Isolated bindings for the retry lineage only. Neither archived reader is patched.
guard=r.module(HERE/"restart2.py","restart3_guard")
guard.PREVIOUS,guard.V1_RAW,guard.V1_RESULT=PREVIOUS,V2_RAW,V2_RESULT
isolated=r.module(HERE/"restart.py","restart3_native")
isolated.STRATUM,isolated.ATTEMPT=STRATUM,ATTEMPT
isolated.identity,isolated.code,isolated.restart_proof=identity,code,guard.restart_proof
native_unpack=isolated.unpack


def unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root):
    verifier,old,d,result=native_unpack(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    if result["status"]!="invalid":
        clock_proof(old,d,result)
    return verifier,old,d,result


isolated.unpack=unpack
render,receipt,cleanup,reader=isolated.render,isolated.receipt,isolated.cleanup,isolated.reader


def verify(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root=r.context.AKS):
    args=(a,b,unit,attempt,operator_sha,image_sha,cluster_uid,namespace_uid,aks_root)
    out=isolated.verify(*args)
    _,old,d,result=unpack(*args)
    out.update(clock_proof(old,d,result))
    return out


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        parser.add_argument("--"+name,required=True)
    opt,tail=parser.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
