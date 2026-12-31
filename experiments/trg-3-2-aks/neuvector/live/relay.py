"""Broker restricted to reads on an enrolled target or signed NV withdrawal/restore."""
from pathlib import Path
import fcntl
import json
import os
import re
import sys
import time
sys.path[:0]=[str(Path(__file__).resolve().parent),"/p5"]
import adapter as A
import http_plan as H
from authorize import SERVICE,OUT,CA
from plan import require,pack,decode,sha,S

def data():
    line=sys.stdin.buffer.readline(2**20+1)
    require(line and len(line)<2**20,"incoming")
    return decode(line)

def emit(x):
    sys.stdout.buffer.write(pack(x)+b"\n")
    sys.stdout.buffer.flush()

def kubeget(path):
    emit(dict(get=path))
    raw=data()
    require(raw["path"]==path and raw["observed"]+2*S>=time.time_ns()>=raw["observed"]-S,"stale")
    return raw["object"]

def trial(doc):
    run=doc["run"]
    pos,=[p for p in H.positions() if p["id"]==run]
    cfg,task=doc["config"],doc["task"]
    require(set(cfg)==set(A.CONFIG) and cfg["Namespace"]==A.TARGET_NS and cfg["Backend"]=="C"
            and cfg["Workload"]=="target" and cfg["JournalNamespace"]=="trg31-hc-u"
            and cfg["JournalName"]==run and task["assessment"]=="assessment","scope")
    require(task["exclusive_until_ns"]<=time.time_ns()+180*S and task["uid"] and
            task["cluster_uid"]==cfg["ClusterUID"] and task["namespace_uid"]==cfg["NamespaceUID"],"lease")
    require(re.fullmatch("target-[a-z0-9]{6,12}-[a-z0-9]{5}",task["pod"])
            and task["replicaset"]==task["pod"].rsplit("-",1)[0],"pod")
    require(A.NAME.fullmatch(doc["node"]) and doc["trg_linked"] is (pos["arm"]=="TRG32")
            and doc["other_deny_uids"]==[] and doc["witness_deny_uids"]==[] and doc["lost"]==0,"exclusive")
    return pos

def live(doc,api):
    pos=trial(doc)
    cfg,task=doc["config"],doc["task"]
    run=pos["id"]
    node=doc["node"]
    uid=task["uid"]
    op=doc["op"]
    require(op in ("probe","withdraw","restore"),"operation")
    root=OUT/run
    root.mkdir(exist_ok=True,mode=0o700)
    observe=A.LiveReader(cfg,kubeget,lambda action,u:task)
    if op=="probe":
        pod,p,owner=observe("grant",uid)
        value=decode(p["record"])
        rec=A.verify_record(cfg,p,"restore",time.time_ns(),renewal=value["Generation"]>1)
        A.verify_lineage(pod,owner,cfg,rec)
        cid=A.identity(pod,cfg,uid,run,node)
        sandbox,quarantined,state,identity=A.lookup(api.call,cid,task["pod"],node)
        require(not quarantined and state!="quarantined","initial_quarantine")
        require(bool(pod["spec"].get("initContainers")) is (pos["arm"]=="TRG32"),"initial_actuator")
        if pos["arm"]=="TRG32":
            gate,=pod["spec"]["initContainers"]
            require(gate["name"]=="trg31-gate","gate")
        guard=dict(uid=uid,cid=cid,sandbox=sandbox,node=node,scope=A.scope_hash(cfg),
                   agent=list(identity),generation=rec["Generation"],binding=rec["Binding"])
        with (root/"target").open("xb") as f:f.write(pack(guard))
        emit(dict(ready=True,trial=run,capable=True,quarantine=False,checked_reads=3,pod_sha256=sha(uid.encode())))
        return
    require(pos["arm"]=="NeuVector" and pos["stimulus"]=="quarantine" and not doc["trg_linked"],"arm")
    before=decode((root/"target").read_bytes())
    require(before["node"]==node and before["uid"]==uid and before["scope"]==A.scope_hash(cfg),"target_mismatch")
    def checked(action,current_uid):
        pod,proof,refs=observe(action,current_uid)
        d=A.verify_record(cfg,proof,action,time.time_ns())
        require(current_uid==uid and d["Generation"]>before["generation"] and d["Binding"]==before["binding"]
            and not pod["spec"].get("initContainers") and A.identity(pod,cfg,uid,run,node)==before["cid"],"wrong_instance")
        return pod,proof,refs
    class Narrow:
        def call(self,cid,cmd):
            require(cid in (before["cid"],before["sandbox"]) and (cmd=="read" or cid==before["sandbox"]),"endpoint")
            require(cmd in ("read","config",op),"write_scope")
            v=api.call(cid,cmd)
            if cmd=="read":
                work=v["workload"]
                require([work["host_id"],work["enforcer_id"]]==before["agent"],"wrong_enforcer")
            return v
    def record(event):
        with (root/"adapter.jsonl").open("ab") as f:
            f.write(pack(event)+b"\n");f.flush();os.fsync(f.fileno())
        emit(dict(event=event))
    bridge=A.Bridge(run,cfg,node,Narrow(),checked,record)
    if op=="restore":
        prev=decode((root/"withdraw.done").read_bytes())
        prev["agent"]=tuple(prev["agent"])
        bridge.done.append(prev)
    with (root/(op+".start")).open("xb") as f:f.write(pack(A.stamp()))
    bridge.apply(op,uid)
    with (root/(op+".done")).open("xb") as f:f.write(pack(bridge.done[-1]))
    emit(dict(applied=op,trial=run,confirmed_http=False))

def main():
    os.umask(0o077)
    expiry=int((OUT/"expiry").read_text())
    require((OUT/"key").is_file() and time.time()<expiry-5,"expired")
    api=A.Transport(SERVICE,CA,OUT/"key")
    if sys.argv[1:]==["hold"]:
        emit(dict(stage="waiting",controller_channel="TLS",expiry=expiry))
        while time.time()<expiry-10:time.sleep(min(5,max(0,expiry-10-time.time())))
        return
    require(sys.argv[1:]==["run"],"invocation")
    with (OUT/"bridge.lock").open("a") as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        live(data(),api)
if __name__=="__main__":
    try:main()
    except Exception as e:
        code=str(e) if isinstance(e,ValueError) and re.fullmatch(r"[a-z0-9_]{1,60}",str(e)) else type(e).__name__
        emit(dict(refused=code))
        raise SystemExit(3)
