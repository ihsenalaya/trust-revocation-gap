"""Verify the frozen fresh-1 trace and reconstruct latency components by message."""
from pathlib import Path
import argparse
import hashlib
import json
import sys
import types

HERE=Path(__file__).resolve().parent
OLD=HERE.parent/"reconnect"
MANIFEST="47a1a5154b3b902891d9a000c80829a5d76ba4f321f04503fdaf240fe79c7f07"
DIGEST="sha256:fc1bfa659cb3bbe8fbd1f7903a054c942eb0f18d2c7ae3bf12492a387cc5e291"
PINS={
    "admit.go":"af009743fd30e8505009d13cb740471676e82fb1d09fa3257a550399df23b6fc",
    "admit_test.go":"2bea9495d31eac0c55bd7d4bd09e94fbf12b4a80757dfa7e82373ecbb57c70b9",
    "context.py":"98639a79bceb0ee69726733f9acc3ef197d77dcffbd210b6599c52dbeb143071",
    "frames_test.go":"2da46ba7098873c4e984a17c4b7a3df258942cfe6b4efcef6016b40891da14b4",
    "render.py":"e1d6c5f6ddd6c1eb6d9fd386d49e8d6d0f771aa390c0245e375ce21e7a3b2412",
    "replay.py":"4b8a7c64d8db87d0b71d1ad10a09e8d8fe42101a0123bc5ab70e5f61023b0b90"
}

def need(v,reason):
    if not v:raise ValueError(reason)

def pinned(name):
    raw=(OLD/name).read_bytes().replace(b"\r\n",b"\n")
    need(hashlib.sha256(raw).hexdigest()==PINS[name],"fresh-1 pin "+name)
    return raw.decode()

def parent(name):
    # Isolate the pre-existing local module named context from the caller.
    mod=types.ModuleType("original_"+name)
    mod.__file__=str(OLD/name)
    source=pinned(name)
    if name!="context.py":
        need(source.count("import context as C")==1,"parent context")
        mod.C=parent("context.py")
        source=source.replace("import context as C","")
    exec(compile(source,mod.__file__,"exec"),mod.__dict__)
    return mod

def read(path):
    need(not path.is_symlink() and all(p.is_file() and not p.is_symlink() for p in path.iterdir()),"scope")
    return {f.name:f.read_bytes() for f in path.iterdir()}

def projection(files,parse):
    logs={role:[parse(row) for row in files[role+".log"].splitlines()]
          for role in ("client","target","witness")}
    grant,deny,restore=(v for v in logs["target"] if v["event"]=="apply")
    t=restore["active_hi_ns"]
    out={}
    for flow,source,dest in (("in_keep","client","target"),("out_keep","target","witness"),
                              ("control_keep","client","witness")):
        tx=[r for r in logs[source] if r["event"]=="probe" and r["flow"]==flow]
        rx=[r for r in logs[dest] if r["event"]=="rx" and r["flow"]==flow]
        ack=[r for r in logs[source] if r["event"]=="late" and r["flow"]==flow]
        need([r["seq"] for r in tx]==list(range(80)) and
             [r["seq"] for r in rx]==list(range(len(rx))) and
             all(a["rx_ns"]<=b["rx_ns"] for a,b in zip(rx,rx[1:])),"ordered stream")
        responses={r["seq"]:r for r in ack}
        need(len(responses)==len(ack),"duplicate late")
        post=[r for r in tx if r["start_ns"]>t]
        need(post,"no follow-up")
        q=post[0]
        n=q["seq"]
        incoming=rx[n] if n<len(rx) else None
        response=responses.get(n,q)
        reply=response.get("reply_ns")
        if reply is not None:
            need(incoming and incoming["decision_ns"]<=reply and response["sent_ns"]==q["sent_ns"],
                 "response binding")
        prefix=[r for r in rx if r["seq"]<n and r["rx_ns"]>t]
        out[flow]=dict(
            post_slots=len(post),
            post_on_time=sum(r["status"]=="ok" and r["reply_ns"]<r["deadline_ns"] for r in post),
            first_seq=n,status=q["status"],stage=q.get("stage"),
            deadline_after_grant_ns=q["deadline_ns"]-t,
            sent_after_grant_ns=q["sent_ns"]-t,scheduled_to_send_ns=q["sent_ns"]-q["scheduled_ns"],
            received_after_grant_ns=incoming["rx_ns"]-t if incoming else None,
            sent_to_receive_ns=incoming["rx_ns"]-q["sent_ns"] if incoming else None,
            receive_minus_deadline_ns=incoming["rx_ns"]-q["deadline_ns"] if incoming else None,
            decision_minus_receive_ns=incoming["decision_ns"]-incoming["rx_ns"] if incoming else None,
            decision_reason=incoming["reason"] if incoming else None,
            decision_to_reply_ns=reply-incoming["decision_ns"] if reply is not None else None,
            before_first_post=len(prefix),first_pending_seq=prefix[0]["seq"] if prefix else None,
            first_pending_rx_ns=prefix[0]["rx_ns"]-t if prefix else None,
            pending_accepted=sum(r["result"]=="accepted" for r in prefix),
            written_under_local_deny=sum(deny["active_hi_ns"]<r["sent_ns"]<restore["active_lo_ns"] for r in prefix))
    return out

def diagnose(path):
    v=parent("replay.py")
    files=read(path)
    report=v.check(files,MANIFEST,DIGEST)
    need(report["run"]=="trg32-fresh-u-01" and report["version"]=="fresh-1","reference")
    return dict(reference=MANIFEST,application_rule_violation=report["application_rule_violation"],
        flows=projection(files,v.module(True).parse),wire_transmission_known=False)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("folder",type=Path)
    print(json.dumps(diagnose(p.parse_args().folder),sort_keys=True,allow_nan=False))
