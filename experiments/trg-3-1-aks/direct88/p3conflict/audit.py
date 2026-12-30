"""P3Conflict. Strict extension of the unchanged, pinned dd2f offline replay.
No names, raw payloads or UIDs in the output. Inputs are never rewritten.
"""
import hashlib
from pathlib import Path

FIX_PIN="285a636c5455a1c90135ca2d9d1f21f69f811fa9194563d403f3499b80a4b960"
PRIOR="a0c3960069d3d7b824d6d9388dc25d7d0b5055b21c6ab8876681b998a55151a6"
PC_BINARY="0e92a6e9d0a3c1b49d2a1b4edbcb5feb5b443c4a55cd0f2d0d57ba2f62998979"
PC_IMAGE="sha256:c8427ab7cedfd1268f70d0dd4431ec46a408ee5c2d361a3f9836730c2cc0e70d"
PC_MODULES={
    "oldfix.py":FIX_PIN,
    "mount_pc.py":"162afa5dd883c849d8f022a450e214611881f6bd2039e7a4b3194b7510f65b0a",
    "wave.py":"698b21c402274ba1ed3d8c600d5fb7240198e5d4dafed43566d8ffdc91f76a36",
    "lease.py":"4cd7db0c683e39a4eae7bcb54faa7098150ac734cc44e94c8143e5725aa2f89e",
    "evaluate.py":"00a0b8a400fbf410f2b92937eb5e59668ef60ff4fd20dcb1f9b397f8f425e960",
}
NS="/namespaces/trg31-hc-a/"
POD="/api/v1"+NS+"pods"
CM="/api/v1"+NS+"configmaps/"
APP="/apis/apps/v1"+NS
ATA="/apis/trust.trustgap.io/v1alpha1"+NS+"artifacttrustassessments/"


def _scope(receipt,opening):
    check(HEX.fullmatch(PC_BINARY) and re.fullmatch("sha256:[0-9a-f]{64}",PC_IMAGE) and
          receipt["rank"]==2 and receipt["id"]=="p3-01-80-2" and receipt["previous_sha256"]==PRIOR
          and all(opening["pins"]["modules"].get(k)==v for k,v in PC_MODULES.items()),"control_pin")
    receipt.update(additional_primary_units=0,control="P3Conflict-80-2",linux_exit_proven=False,
                   profile="AKS-3.1-multi-B-P3Conflict-v1")


def _transport(rows):
    # A transport sequence is global. Group by path only after checking no
    # row was lost across any of the two dispatchers. Match each row once.
    check(sorted(x["sequence"] for x in rows)==list(range(1,len(rows)+1)),"http_sequence")
    table=collections.defaultdict(list)
    for x in rows:
        path=x["path"].split("?")[0]
        check(type(x["code"]) is int and type(x["failed"]) is bool and
              0<x["start_clock_mono_ns"]<=x["headers_clock_mono_ns"],"http_time")
        if x["method"]=="POST" and path.endswith("/eviction"):
            check(re.fullmatch(POD+r"/pc-02-[0-7][0-9]-[a-z0-9-]+/eviction",path),"eviction_scope")
        table[x["method"],path].append(x)
    for key in table:table[key].sort(key=lambda r:r["start_clock_mono_ns"])
    return table


def _http(table,method,path,begin,end,expected):
    # Project named responses onto their exact enclosing monotonic interval.
    # Shared LIST rows may be concurrent. They are counted only once.
    entries=table[method,path]
    for i,x in enumerate(entries):
        if not (begin<=x["start_clock_mono_ns"]<=x["headers_clock_mono_ns"]<=end):continue
        code=x["code"]
        category=("ok" if 200<=code<300 else str(code) if code in (404,409,429,503) else "other")
        if expected in ("ok","404","409","429","503"):
            if x["failed"] or category!=expected:continue
        elif expected not in ("timeout","cancelled","rejected"):raise Reject("unknown_http")
        entries.pop(i)
        return code
    raise Reject("missing_direct_http")


def _validate_fence(x,original,ident):
    check(x["deployment_uid"]==ident["dep"] and x["ata_uid"]==ident["ata"] and
          x["anchor_uid"]==ident["anchor"] and x["channel_uid"]==ident["channel"] and
          x["generation"]==original["generation"] and x["state"]=="REVOKED" and x["action"]=="evict" and
          x["marker"]=="true" and type(x["desired"]) is int and x["desired"]==0 and
          all(x[k] for k in ("anchor_rv","channel_rv","dep_rv","sets_rv","pods_rv")),"fence_subject")
    check(type(x["authorized"]) is bool and type(x["sets"]) is list and type(x["members"]) is list,"fence_shape")
    sets=index(x["sets"],"UID")
    check(all(q["UID"] and q["RV"] and q["Name"] for q in x["sets"]+x["members"]),"fence_members")
    replaced={p["UID"] for p in x["members"] if p["UID"]!=original["uid"]}
    if x["authorized"]:
        check(x["dep_gen"]==x["observed"]>0 and original["rs"]==ident["rs"] and
              original["rs"] in sets and sets[original["rs"]]["Name"]==ident["setname"] and
              all(s["Want"]==0 and s["Gen"]==s["Observed"]>0 for s in x["sets"]) and
              len(x["members"])<=1 and not replaced and
              all(q["Parent"]==original["rs"] and q["Name"]==original["pod"] and
                  type(q["Deleting"]) is bool for q in x["members"]),"unsafe_fence")
    return replaced


def _trace(events,disp,end,ident,table,revocations,shared_lists=None):
    # One original Pod UID in one native reconciliation. The original owner
    # is also bound to the independent pre-barrier inventory.
    first=events[0]
    target=ident["target"]
    check(first["phase"]=="post" and first["pod"].startswith(target+"-") and
          (first["pod"],first["uid"]) in ident["pods"] and first["uid"] and
          first["generation"] in revocations,"post_identity")
    uri=POD+"/"+first["pod"]
    previous=disp["clock"]["hi_ns"]
    codes=[]
    reads=[]
    replaced=set()
    fences=0
    direct=0
    last=None
    fence=None
    resolved=False
    for i,x in enumerate(events):
        stamp=x["clock"]
        lo,hi=stamp["lo_ns"],stamp["hi_ns"]
        phase=x["phase"]
        check(previous<=lo<=hi<=end["clock"]["lo_ns"] and x["request_id"]==disp["request_id"]==end["request_id"]
              and x["slot"]==disp["slot"]==end["slot"] and x["pod"]==first["pod"] and
              x["uid"]==first["uid"] and not resolved,"dispatch_window")
        check(x["attempt"]==len(codes)+int(phase=="post")<=2,"eviction_bounds")
        if phase=="post":
            check(x["target"]==target and x["deployment_uid"]==ident["dep"] and x["ata_uid"]==ident["ata"]
                  and x["rs"]==ident["rs"] and x["generation"]==first["generation"] and x["rv"],"post_binding")
            if i:
                check(codes==[409] and last=="fence" and len(reads)<3 and fence["authorized"] and
                      len(fence["members"])==1 and not fence["members"][0]["Deleting"] and
                      reads[-1]["result"]=="ok" and not reads[-1]["deleting"] and
                      reads[-1]["current_uid"]==x["uid"] and
                      reads[-1]["current_rv"]==fence["members"][0]["RV"]==x["rv"]!=first["rv"],"unsafe_retry")
            codes.append(_http(table,"POST",uri+"/eviction",previous,lo,x["result"]))
        elif phase=="get":
            check(last in ("post","fence") and codes[0] in (404,409) and
                  x["pass"]==len(reads)+1<=3 and type(x["absent"]) is bool,"get_order")
            code=_http(table,"GET",uri,previous,lo,x["result"])
            if x["absent"]:
                check(code==404 and x["result"]=="404" and not x["current_uid"] and not x["current_rv"],"named_404")
                direct+=1
            if x["result"]=="ok":
                check(code==200 and x["current_uid"] and x["current_rv"],"named_200")
                if x["current_uid"]!=first["uid"]:replaced.add(x["current_uid"])
            reads.append(x)
            fence=None
        elif phase=="fence":
            check(last=="get" and codes[0]==409 and x["pass"]==len(reads) and
                  (reads[-1]["absent"] or reads[-1]["result"]=="ok"),"fence_order")
            for path in (ATA+target,APP+"deployments/"+target,CM+"trg31-anchor-"+target,
                         CM+"trg31-decision-"+target,APP+"replicasets",POD):
                if shared_lists is not None and path in (POD,APP+"replicasets"):
                    shared_lists.append((lo,previous,path))
                else:check(_http(table,"GET",path,previous,lo,"ok")==200,"fence_read")
            replaced.update(_validate_fence(x,first,ident))
            fence=x
            fences+=1
        elif phase=="absence":
            check(last=="fence" and x["pass"]==len(reads) and not replaced and
                  reads[-1]["absent"] and fence["authorized"] and not fence["members"],"absence_unverified")
            resolved=True
        else:raise Reject("eviction_phase")
        previous=hi
        last=phase
    if codes[0] in (404,409):check(bool(reads),"missing_pod_get")
    if codes[0]==404:
        check(len(events)==2 and len(reads)==1,"404_sequence")
    if end["result"]=="ok":
        check((codes[0]==409 and resolved) or (codes[0]==404 and direct==1) or
              (200<=codes[0]<300 and first["result"]=="ok"),"unresolved_success")
    return dict(codes=codes,confirmed=resolved,direct_404=direct,gets=len(reads),fences=fences,replacements=replaced)



def _control(files,initial,ch0,ch1,streams,verified):
    ops=lines(files,"operator.jsonl")
    dispatch=index([e for e in ops if e["event"]=="trg31_multi_dispatch"],"request_id")
    ends=index([e for e in ops if e["event"]=="trg31_multi_end"],"request_id")
    http=_transport(lines(files,"transport.jsonl"))
    revocations=collections.defaultdict(dict)
    traces=collections.defaultdict(list)
    for x in ops:
        if x["event"]=="trg31_decision" and x["state"]=="REVOKED":
            revocations[x["assessmentUID"]][int(x["generation"])]=x
        if x["event"]=="trg31_multi_eviction":traces[x["request_id"],x["uid"]].append(x)
    subjects={}
    seen=set()
    for n in verified:
        rs=initial["replicasets"][n]
        p0,=initial["pods"][n]
        def channel(key):
            k=key+n
            a,b=(z["data"][n][k]["uid"] for z in (ch0,ch1))
            check(a and a==b,"stable_channel")
            return a
        cohort={(p0["name"],p0["uid"])}
        for row in streams["pods"]:
            for q in row["data"]["items"].get(n,[]):
                check(q["owner"]==rs["uid"] and q["uid"] and q["rv"] and
                      q["name"].startswith(rs["name"]+"-"),"pod_owner")
                cohort.add((q["name"],q["uid"]))
        ids={uid for _,uid in cohort}
        check(not seen.intersection(ids) and len(ids)==len(cohort),"changed_pod_name")
        seen.update(ids)
        subjects[n]=dict(target=n,dep=initial[D][n]["uid"],ata=initial[A][n]["uid"],
                        anchor=channel("trg31-anchor-"),channel=channel("trg31-decision-"),
                        rs=rs["uid"],setname=rs["name"],pods=cohort)
    counters=collections.Counter()
    by_http=collections.Counter()
    cross=collections.Counter()
    hit=set()
    conflict=set()
    unresolved=set()
    replacement=set()
    # Earliest deadline first. Two LIST operations can overlap. Their
    # individual bodies are not available in the HTTP trace.
    shared_lists=[]
    per_target=collections.Counter()
    for (req,uid),events in sorted(traces.items(),key=lambda z:z[1][-1]["clock"]["lo_ns"]):
        n="pc-02-%02d"%dispatch[req]["slot"]
        ident=subjects[n]
        hit.add(n)
        per_target[n]+=1
        trace=_trace(events,dispatch[req],ends[req],ident,http,revocations[ident["ata"]],shared_lists)
        codes=trace["codes"]
        by_http.update(map(str,codes))
        replacement.update(trace["replacements"])
        final=ch1["data"][n]["trg31-decision-"+n]["data"]
        cross[codes[0],final["state"],final["operational"]]+=1
        counters.update({"post_retries":len(codes)-1,"direct_gets":trace["gets"],"direct_404":trace["direct_404"],
                         "fences":trace["fences"],"resolved_conflict_calls":int(trace["confirmed"])})
        if codes[0]==409:
            conflict.add(n)
            if not trace["confirmed"]:unresolved.add(n)
    for end,start,path in sorted(shared_lists):
        check(_http(http,"GET",path,start,end,"ok")==200,"fence_list")
    check(all(not vals for (method,path),vals in http.items()
              if (method=="POST" and path.endswith("/eviction")) or
                 (method=="GET" and path.startswith(POD+"/pc-02-"))),"unlinked_http")
    return dict(eviction_http=dict(by_http),dispatch_pods=len(traces),targets_with_post=len(hit),
        targets_without_post=len(verified)-len(hit),conflicting_targets=len(conflict),
        targets_reconciled_with_multiple_post_groups=sum(v>1 for v in per_target.values()),
        dispatch_retries_scheduled=sum(e["retry_ns"]>0 for e in ends.values()),
        unresolved_conflict_calls=sum(events[0]["result"]=="409" for events in traces.values())-counters["resolved_conflict_calls"],
        conflict_unresolved_targets=len(unresolved),observed_replacements_on_recheck=len(replacement),
        applied_at_end_with_unresolved=sum(verified[n]["channel_applied"] for n in unresolved),
        final_channel_by_initial_request=[dict(http=k[0],state=k[1],operational=k[2],count=v)
                                          for k,v in sorted(cross.items())],
        **{k:counters[k] for k in ("post_retries","direct_gets","direct_404","fences","resolved_conflict_calls")})


def _reader():
    raw=(Path(__file__).resolve().parents[1]/"p3fix"/"audit.py").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=FIX_PIN:raise ValueError("unapproved_reader")
    s=raw.decode().replace("d88p3fix","d88p3conflict").replace("pf-{rank:","pc-{rank:")
    for a,b in [
        ("1<=rank<=32","rank==2"),
        ('BINARY="8bf47753d8767cf04668e5db51185c50b91c35493a2704e80536d8bbc9314735"','BINARY=PC_BINARY'),
        ('IMAGE="sha256:5509a37fa3b1134e1501e0408f815bcb0a3f02df837eeba968fbbedebe2aec37"','IMAGE=PC_IMAGE'),
        ('profile="AKS-3.1-multi-B-P3fix-v1"','profile="AKS-3.1-multi-B-P3Conflict-v1"'),
        ("    return receipt,op,plan,result,cleanup,files,clock",
         "    _scope(receipt,op)\n    return receipt,op,plan,result,cleanup,files,clock"),
        ("    return receipt\n\ndef audit(read",
         "    receipt.update(_control(files,initial,ch0,ch1,streams,verified))\n    return receipt\n\ndef audit(read")]:
        if s.count(a)!=1:raise ValueError("reader_drift")
        s=s.replace(a,b)
    return compile(s,"p3conflict-audit","exec")

exec(_reader())
