"""Separate early-bound control. All code inherited from fast01 remains pinned."""
import argparse
import hashlib
import inspect
import json
from pathlib import Path
import re
import sys
import types

HERE=Path(__file__).resolve().parent
P=HERE.parent
sys.path.insert(0,str(HERE))
import context_fast2
import fast as parent
need,sha,pack,r,fresh=parent.need,parent.sha,parent.pack,parent.r,parent.fresh
S,U=parent.S,parent.U
UNIT=parent.UNIT
ATTEMPT="v32fast02"
STRATUM="p1432-fast-drain-v2"
CONTEXT="710f8ca96353ead0f309a60048fe719bbeec982b7ff580f0260905765fcee0cc"
IMAGE="47fd76889c53af0c627746a6739f7653292c3a01791940c6d23c0f2ec21b419c"
BINARY="6cc73452b702be781b7c0b899df0f67ca08ec8bc6762961e7291df7889b7000a"

def code(lib,binary):
    need(binary==BINARY and re.fullmatch("[a-f0-9]{64}",BINARY),"operator-pin")
    files=parent.code(lib,parent.BINARY)
    s=files["collect.py"]
    need(sha(s.encode())=="c279062d0ae8f9e4397a03ade41dbca79ff56f0665a3a93928d8ee7bcd640013","collector-pin")
    for before,after in [
      (parent.BINARY,binary),
      ('        self.proc=start32(self,signing_key,binary,env)',
       '''        self.data["early_events"]=[]
        env["TRG32_FAST_BASELINE"]="1"
        self.proc=start32(self,signing_key,binary,env)'''),
      ('                    if b"trg32_journal_commit" in line:',
       '''                    if b"trg32_fast" in line and line.strip().startswith(b"{"):
                        self.data["early_events"].append([stamp(),json.loads(line)])
                    if b"trg32_journal_commit" in line:'''),
      ('channel["operational"] in ("failed","applied")',
       'channel["operational"] in ("failed","applied","pending")'),
      ('        fresh_confirm(t,run)\n        restart_stop(t,run["first_stop"])',
       '''        fresh_confirm(t,run)
        lo=stamp()
        obj=t.api.request(ATA_PATH)
        hi=stamp()
        m=obj["metadata"]
        need(m["uid"]==t.uid[1] and m["resourceVersion"] and m["namespace"]==NS and
             m["name"]==WORK and not m.get("deletionTimestamp"),"withdrawal-subject")
        status=obj.get("status",{})
        run["withdrawal_ata"]=dict(before=lo,after=hi,uid=m["uid"],rv=m["resourceVersion"],
            generation=m["generation"],observed=status.get("observedGeneration"),state=status.get("trustState"),
            action=status.get("currentEnforcementAction"),
            conditions=[v for v in status.get("conditions",[]) if v["type"]=="TRG31Applied"])
        restart_stop(t,run["first_stop"])''')]:
        s=lib.replace_once(s,before,after)
    need(s.index("self.restart_args=")<s.index('env["TRG32_FAST_BASELINE"]'),"scope")
    compile(s,"collect.py","exec")
    files["collect.py"]=s
    return files

def first_proof(d):
    """Cross-check the last applied grant with the first scale-down observation."""
    q=d["restart32"]
    prior,rev=(e for _,e in d["commits32"][-2:])
    pre=json.loads(prior["data"]["record"])
    ids=q["fast_origin"]
    times=[]
    def utc(p):
        t=fresh.base.point(p)
        times.extend([t-p[0],t-p[2]])
        return t
    utc(d["controller_clock"][-1])
    early=d["early_events"]
    need(len(early)>=2,"missing-initial")
    certs=early[:-1]
    need(all(e["kind"]=="certified" and e["event"]=="trg32_fast" and utc(e["sample"])<=utc(at)
             for at,e in certs),"earlier-failure")
    when,c=certs[-1]
    ref=c["baseline"]
    before=d["grant_reads"][-1][2]
    need(pre["Generation"]==prior["generation"]==ref["Generation"]==rev["generation"]-1 and
         pre["State"]=="TRUSTED" and pre["Digest"]==d["selected"]==ref["Digest"] and
         ref["JournalRV"]==prior["rv"] and ref["IDs"]==ids and
         before["rv"]==c["channel_rv"] and len(ref["Versions"])==2 and all(ref["Versions"]) and
         utc(prior["post"])<=utc(c["sample"])<utc(d["commits32"][-1][1]["pre"]),"trusted-origin")
    pre_items=[p for row in d["api"] if row["b"][1]<d["t0"][1] for p in row["items"]]
    need(all(any(p["uid"]==uid and p["pod_rv"]==rv and p["rs"]==ids[2] and p["running"] and
                 p["ready"] and not p["deleting"] for p in pre_items) for uid,rv in zip(ids[3:],ref["Versions"])),
         "unseen-baseline")
    mark,e=early[-1]
    ch=q["withdrawal"][2]
    st=q["withdrawal_ata"]
    cond,=st["conditions"]
    generation=rev["generation"]
    need(e["event"]=="trg32_fast" and e["kind"]=="published" and e["operational"]=="pending" and
         e["generation"]==generation and e["journal_rv"]==rev["rv"] and e["status_ok"] is True and
         e["channel_rv"]==ch["rv"] and ch["data"]["operational"]=="pending" and
         ch["data"]==dict(d["terminal32"][2]["data"],operational="pending"),"first-publication")
    need(st["uid"]==ids[1] and st["rv"] and st["generation"]==st["observed"]==cond["observedGeneration"]>0
         and st["state"]=="REVOKED" and st["action"]=="evict" and cond["type"]=="TRG31Applied"
         and cond["status"]=="False" and cond["reason"]=="APIReconciliation"
         and cond["message"]=="generation="+str(generation)+" operational=pending","first-assessment")
    fences=[(a,json.loads(x)) for a,x in d["fences"] if a[0]<=q["first_stop"]["before"][0]]
    need(len(fences)==1,"initial-fences")
    stamp,b=fences[0]
    need(b["Ready"] is True and b["Live"]==0 and b["Generation"]==b["Observed"]>0 and
         b["Deployment"]==ids[0] and ids[2] in {v["UID"] for v in b["Sets"]} and
         all(v["Generation"]==v["Observed"]>0 and v["Desired"]==0 and v["RV"] for v in b["Sets"]),"first-fence")
    need(utc(rev["post"])<=b["UTC"]<=utc(e["sample"])<=utc(mark)<=utc(q["start"]) and
         b["UTC"]<=utc(stamp)<=utc(mark) and utc(q["withdrawal"][-1]["after"])<=utc(st["before"])<=
         utc(st["after"])<=utc(q["first_stop"]["before"]) and max(times)-min(times)<=U,"first-order")
    proof=e["drain"]
    need(proof and proof["Generation"]==generation and proof["JournalRV"]==rev["rv"] and
         [proof["Deployment"],proof["Assessment"],proof["RS"]]==ids[:3] and
         proof["DeploymentGeneration"]==proof["Observed"]==b["Generation"] and
         proof["Until"]==max(p["DeleteAt"] for p in proof["Pods"]),"first-drain")
    old={p["UID"]:p for p in proof["Pods"]}
    need(len(old)==len(proof["Pods"])==2 and set(old)==set(ids[3:]) and
         all(p["Owner"]==ids[2] and p["RV"] and p["Grace"]==30 for p in old.values()),"first-drain-identity")
    first=q["fast_events"][0][1]
    need(first["operational"]=="pending" and first["channel_rv"]==ch["rv"] and
         all(p["DeleteAt"]==old[p["UID"]]["DeleteAt"] for p in first["drain"]["Pods"]),"drain-continuity")
    channel="/api/v1/namespaces/trg31-hc-u/configmaps/trg31-decision"
    initial=list(map(json.loads,d["instrument"]["transport.jsonl"].splitlines()))
    put,=[x for x in initial if x["method"]=="PUT" and x["path"].split("?")[0]==channel and x["start_ns"]>=d["commit"][1]]
    need(put["code"]==200 and put["failed"] is False and rev["post"][1]<=put["start_ns"]<=
         put["headers_ns"]<=b["UTC"],"first-channel-write")
    after=list(map(json.loads,q["instrument"]["transport.jsonl"].splitlines()))
    last,=[x for x in after if x["method"]=="PUT" and x["path"].split("?")[0]==channel]
    need(last["code"]==200 and last["failed"] is False,"final-channel-write")
    positions=[x for x in q["fast_events"] if x[1]["kind"]=="published"]
    cycle=next(i for i,(_,x) in enumerate(positions) if x["operational"]=="applied")
    previous=positions[cycle-1][1]["sample"][1]
    calls=[x for x in after if previous<=x["start_ns"]<=last["start_ns"] and x["method"]=="GET"]
    overlap=sum(1 for i,x in enumerate(calls) if x["path"].endswith("/deployments/p14-work") and
        any(z["path"].endswith("/artifacttrustassessments/p14-work") and
            max(z["start_ns"],x["start_ns"])<min(z["headers_ns"],x["headers_ns"]) for z in calls))
    measured=[e for _,e in q["fast_events"] if e["kind"]=="hint" and e["result"]=="empty" and
              previous<=e["sample"][1]<=last["start_ns"]]
    need(len(measured)<=1,"empty-wakeup")
    lo=d["t0"][1]
    hi=d["commit"][1]
    def relative(a,b):return [a-hi,b-lo]
    out=dict(confirmed_initial_pending=True,first_pending_observed=True,first_channel_failures=0,
             initial_status_reads=1,first_ata_pending_observation_ns=relative(st["before"][1],st["after"][1]),
             channel_pending_write_ns=relative(put["start_ns"],put["headers_ns"]),
             initial_drain_pods=len(old),last_transition_overlapping_get_pairs=overlap,
             last_applied_put_elapsed_ns=last["headers_ns"]-last["start_ns"],
             initial_barrier_ready=True,initial_terminal_grace_s=30,
             hint_to_applied_ns=None,empty_hint_ns=None,post_hint_reads=None)
    if measured:
        signal=measured[0]
        a,b=signal["pre"][1],signal["sample"][1]
        out.update(empty_hint_ns=relative(a,b),hint_to_applied_ns=[last["start_ns"]-b,last["headers_ns"]-a],
                   post_hint_reads=sum(x["start_ns"]>=b for x in calls))
    return out

def compose():
    """Only these substitutions differ in the pinned staged reader."""
    module=parent.source_module(P/"fast/fast.py","70aedcdb700fafc7c4d63071508e30f0821e2509e9fc594c469ea1f397ceed87",[
      ('d["plan"]["attempt"]=="v32fast01"','d["plan"]["attempt"]=="v32fast02"'),
      ("    mod.BINARY=BINARY",'''    if allow_pending:
        mod=source_module(P/"fresh/fresh.py","0492a153e601dbd12c24829b6b36e794394e0d07ae778dc180c5667fc8b3489c",[
            ('d["plan"]["attempt"]=="v32fresh01"','d["plan"]["attempt"]=="v32fast02"'),
            ('else ("failed","applied")','else ("pending",)')])
    mod.BINARY=BINARY'''),
      ('need(len(updates)==2','need(len(updates)==1'),
      ('zip((0,count),updates)','zip((count,),updates)'),
      ('channel_pending_write_ns=span(updates[0]["start_ns"],updates[0]["headers_ns"]),',''),
      ('        extra=drain_proof(d)','        extra=drain_proof(d)\n        extra.update(first_proof(d))')])
    module.STRATUM,module.ATTEMPT,module.BINARY,module.IMAGE=STRATUM,ATTEMPT,BINARY,IMAGE
    module.CONTEXT,module.code,module.context_fast,module.first_proof=CONTEXT,code,context_fast2,first_proof
    return module

mod=compose()
identity,render,receipt,verify,cleanup=mod.identity,mod.render,mod.receipt,mod.verify,mod.cleanup
unpack,reader=mod.unpack,mod.reader

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--aks-root",type=Path,default=r.context.AKS)
    for name in ("image-sha","operator-sha","cluster-uid","namespace-uid"):
        p.add_argument("--"+name,required=True)
    opt,tail=p.parse_known_args()
    result=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(result,separators=(",",":")))
