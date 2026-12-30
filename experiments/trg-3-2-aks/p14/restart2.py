"""Instrumental retry only. Use the existing restart reader without changing v1."""
import argparse
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import restart as v1

UNIT,IMAGE,BINARY=v1.UNIT,v1.IMAGE,v1.BINARY
STRATUM="p1432-restart-replay-v2"
ATTEMPT="v32restart02"
PREVIOUS="v32restart01"
V1_RAW="64a42388457477b15f939558e54457be5dc856210dd8c9c7223259ad394a6534"
V1_RESULT="2bbaccd1d4c8cc884e5ddec6193c29ee626cbbf9157df8ce401a8edf3ce8b43d"
QUIET=200_000_000
STOP_MAX=1_000_000_000
r=v1.r
need,sha=v1.need,v1.sha


def identity(unit,attempt,image,binary,retry):
    v1.identity(unit,attempt,image,binary,retry)
    need(attempt==ATTEMPT and retry==PREVIOUS,"unauthorized-retry")


# Only the collector is extended. The pinned Go controller emits the retry
# line *after* step() and arm of the next timer follows it. After 4 consecutive
# failed stale-proof reconciliations, the timer is at least two seconds.
PROBE=r'''
def restart_transport(t):
    start=stamp()
    path=ROOT/"restart-transport.jsonl"
    if not path.is_file():
        return
    raw=path.read_bytes()
    finish=stamp()
    if not raw.endswith(b"\n"):
        return
    rows=[json.loads(line) for line in raw.splitlines()]
    run=t.data["restart32"]
    n=len(run["requests"])
    if n<4 or len(run["stale"])!=n or len(run["events"])!=n:
        return
    marker=run["stale"][-1][0]
    fence=run["events"][-1][1]
    if fence.get("Event")!="trg31_scale_fence" or fence.get("Ready") is not True:
        return
    calls=[]
    for rec in rows:
        path=rec["path"].split("?")[0]
        if (rec["method"]=="GET" and path==t.jpath and rec["code"]==200 and not rec["failed"]
            and fence["UTC"]<=rec["start_ns"]<=rec["headers_ns"]<=marker[1]):
            calls.append(rec)
        if rec["headers_clock_mono_ns"]>marker[2]:
            return
    if len(calls)!=1 or not marker[2]<=start[0]<=finish[2]<=marker[0]+900_000_000:
        return
    return dict(before=start,after=finish,cycle=n,sha256=sha(raw),count=len(rows),journal_seq=calls[0]["sequence"])


def restart_quiet(t,n):
    run=t.data["restart32"]
    if n<4 or len(run["stale"])!=n or now()-run["stale"][-1][0][0]>600_000_000:
        return False
    first=restart_transport(t)
    if first is None:
        return False
    restart_snapshot(t)
    wait(first["after"][2]+RESTART_QUIET_NS)
    second=restart_transport(t)
    if (second is None or len(run["requests"])!=n or first["cycle"]!=n or second["cycle"]!=n
        or first["sha256"]!=second["sha256"] or first["after"][2]+RESTART_QUIET_NS>second["before"][0]):
        return False
    t.check()
    run["quiet"]=[first,second]
    return True
'''


def code(lib,binary):
    files=v1.code(lib,binary)
    old=files["collect.py"]
    need(sha(old.encode())=="a2c44bc5106db8ee735537712514f6a03d0acf3c95c0eb79200cc6a5212fe8d7","v1-collector")
    src=lib.replace_once(old,"def restart_control(t,normal):",
          "RESTART_QUIET_NS="+str(QUIET)+"\nRESTART_PREVIOUS="+repr((PREVIOUS,V1_RAW,V1_RESULT))+
          "\n"+PROBE+"\ndef restart_control(t,normal):")
    src=lib.replace_once(src,'if b"stale or absent proof, denial retained" in line:',
                             'if b"TRG31 retry" in line and b"stale or absent proof, denial retained" in line:')
    src=lib.replace_once(src,'first_stop={},second_stop={},instrument={})',
                             'first_stop={},second_stop={},instrument={},previous=list(RESTART_PREVIOUS))')
    src=lib.replace_once(src,
        '                    restart_snapshot(t)\n                    # A further GET may have begun during the API reads.',
        '                    if not restart_quiet(t,len(records)):\n'
        '                        time.sleep(.025)\n'
        '                        continue\n'
        '                    # A further GET may have begun during the API reads.')
    compile(src,"collect.py","exec")
    files["collect.py"]=src
    return files


def quiet_proof(d):
    run=d["restart32"]
    need(run["previous"]==[PREVIOUS,V1_RAW,V1_RESULT],"previous")
    n=len(run["requests"])
    need(n==len(run["events"])==len(run["stale"]) and n>=4,"unfinished-loop")
    raw=run["instrument"]["transport.jsonl"].encode()
    records=[json.loads(line) for line in raw.splitlines()]
    need(sorted(x["sequence"] for x in records)==list(range(1,len(records)+1)),"http-sequence")
    path="/api/v1/namespaces/trg31-hc-a/configmaps/"+d["scope32"]["JournalName"]
    offsets=[]
    def point(v):
        utc=v1.base.point(v)
        offsets.extend((utc-v[0],utc-v[2]))
        return v
    point(d["controller_clock"][-1])
    for i,((received,fence),(stamp,digest)) in enumerate(zip(run["events"],run["stale"])):
        need(fence["UTC"]<=point(received)[1]<=point(stamp)[1] and received[2]<=stamp[0],
             "retry-after-fence")
        if i+1<n:
            need(stamp[2]<=run["requests"][i+1]["begin"]["before"][0],"retry-order")
        reads=[x for x in records if x["method"]=="GET" and x["path"].split("?")[0]==path and
               fence["UTC"]<=x["start_ns"]<=x["headers_ns"]<=stamp[1]]
        need(len(reads)==1 and reads[0]["code"]==200 and reads[0]["failed"] is False and
             0<reads[0]["start_clock_mono_ns"]<=reads[0]["headers_clock_mono_ns"]<=stamp[2],"final-journal")
    need(all(0<x["start_clock_mono_ns"]<=x["headers_clock_mono_ns"]<=stamp[2]
             for x in records),"post-loop-http")
    first,last=run["quiet"]
    for row in (first,last):
        need(row["sha256"]==sha(raw) and row["journal_seq"]==reads[0]["sequence"] and
             row["count"]==len(records) and row["cycle"]==n,"transport-changed")
        need(point(row["before"])[2]<=point(row["after"])[0],"readback-time")
    snapshot=run["snapshots"][-2]
    stopped=point(run["second_stop"]["before"])
    elapsed=last["before"][0]-first["after"][2]
    need(stamp[2]<=first["before"][0] and first["after"][2]<=snapshot["journal"]["before"][0]
         and snapshot["journal_after"]["after"][2]<=last["before"][0]
         and last["after"][2]<=run["final"]["before"][0] and elapsed>=QUIET
         and stopped[2]-stamp[0]<=STOP_MAX and max(offsets)-min(offsets)<=v1.NEAR,"quiet-interval")
    return dict(completed_loops=n,journal_after_fence=n,last_journal_seq=reads[0]["sequence"],
                quiet_ns=elapsed,retry_to_stop_ns=stopped[2]-stamp[0],retry_of=PREVIOUS,
                predecessor_raw_sha256=V1_RAW,predecessor_result_sha256=V1_RESULT)


def restart_proof(d,instance):
    # All checks of the first reader, including every HTTP request through
    # shutdown, are mandatory. Never discard an interrupted or failed GET.
    out=v1.restart_proof(d,instance)
    out.update(quiet_proof(d))
    return out


# Isolated bindings for the same rendering, validation and cleanup routines.
# The unmodified module remains available for the original two archives.
reader_v2=r.module(HERE/"restart.py","restart_v2_isolated")
reader_v2.STRATUM,reader_v2.ATTEMPT=STRATUM,ATTEMPT
reader_v2.identity,reader_v2.code,reader_v2.restart_proof=identity,code,restart_proof
render,verify,receipt,cleanup=reader_v2.render,reader_v2.verify,reader_v2.receipt,reader_v2.cleanup
reader,unpack=reader_v2.reader,reader_v2.unpack

if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        parser.add_argument("--"+name,required=True)
    opt,tail=parser.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
