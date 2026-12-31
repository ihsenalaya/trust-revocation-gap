"""Independent, offline replay of HTTP selectivity and reversal. No claim about kernel verdicts."""
import argparse
import base64
from collections import Counter
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import tarfile
import zlib

SEC=1_000_000_000
TICK=250_000_000
LIMIT=180_000_000
GAP=500_000_000
SKEW=5_000_000
A,U="trg31-hc-a","trg31-hc-u"
ROLES=("client","target","witness")
FLOWS=("target","witness","target_health","witness_health")
STAGES=("before","active","middle","last","after","recovered")
UUID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"

class Rejected(ValueError):pass

def need(ok,key):
    if not ok:raise Rejected(key)

def sha(b):return hashlib.sha256(b).hexdigest()

def unique(pairs):
    out=dict(pairs)
    need(len(out)==len(pairs),"repeated-key")
    return out

def parse(b):
    return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _:need(False,"nonfinite"))

def lines(b):
    return [parse(line) for line in b.splitlines()]

def manifest(files,trusted):
    text=files["SHA256SUMS"]
    need(sha(text)==trusted,"manifest-pin")
    seen=set()
    for line in text.decode("ascii").splitlines():
        h,key=line.split("  ./")
        need(re.fullmatch(r"[a-z0-9.-]+",key) and key not in seen and sha(files[key])==h,"member-digest")
        seen.add(key)
    need(seen==set(files)-{"SHA256SUMS"},"manifest-coverage")

def render_check(cfg):
    # Recompile the private plan with the versioned source, never execute a file from the receipt.
    source=Path(__file__).with_name("render.py")
    env={"__name__":"p2_plan","__file__":str(source)}
    exec(compile(source.read_bytes(),str(source),"exec"),env)
    need(env["render"](cfg["run"],cfg["node"],cfg["registry"])==cfg,"plan-source")

def identities(files,cfg):
    peers={}
    for role in ("target","witness","client"):
        created,initial,final=[parse(files[role+"."+stage+".json"]) for stage in ("create","start","final")]
        pod=cfg["pods"][role]
        uid=created["uid"]
        ip=ipaddress.IPv4Address(initial["ip"])
        need(ip.is_private and not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified),"address")
        need(re.fullmatch(UUID,uid) and created["name"]==pod["metadata"]["name"] and created["rv"],"created")
        for p in (initial,final):
            c=p["container"]
            need(p["name"]==created["name"] and p["role"]==role and p["uid"]==uid and p["rv"] and
                 p["namespace"]==pod["metadata"]["namespace"] and p["labels"]==pod["metadata"]["labels"] and
                 p["node"]==cfg["node"] and p["sa"]=="workload" and p["token"] is False and
                 c["name"]=="http" and c["restartCount"]==0 and c["imageID"].split("@")[-1]==cfg["image"].split("@")[-1] and
                 re.fullmatch("containerd://[a-f0-9]{64}",c["containerID"]) and
                 c["containerID"]==initial["container"]["containerID"],"runtime")
            args=p["args"]
            need(len(args)==3 and args[:2]==[cfg["run"],role] and parse(args[2])==(
                {k:[v["ip"],v["uid"]] for k,v in peers.items()} if role=="client" else {}),"destinations")
        need(initial["phase"]=="Running" and initial["container"]["state"].get("running") and
             final["phase"]=="Succeeded" and final["container"]["state"]["terminated"]["exitCode"]==0 and
             final.get("ip") in (initial["ip"],None,""),"runtime-termination")
        peers[role]=initial
    for key in ("ip","uid"):
        need(len({p[key] for p in peers.values()})==3,"peer-uniqueness")
    need(len({p["container"]["containerID"] for p in peers.values()})==3,"runtime-uniqueness")
    snapshots=lines(files["peers.jsonl"])
    need([(s["stage"],s["namespace"]) for s in snapshots]==[(m,n) for m in STAGES for n in (A,U)],"peer-census")
    for s in snapshots:
        want=sorted(r for r,p in peers.items() if p["namespace"]==s["namespace"])
        need(sorted(x["role"] for x in s["seen"])==want,"peer-count")
        for z in s["seen"]:
            p=peers[z["role"]]
            need(all(z[k]==p[k] for k in ("name","uid","ip")) and z["rv"] and
                 z["container"]==p["container"]["containerID"],"changed-peer")
    return peers

def matches(selector,labels):
    need(set(selector)<=set(("matchLabels","matchExpressions")),"selector-type")
    hits=[labels.get(k)==v for k,v in selector.get("matchLabels",{}).items()]
    for expr in selector.get("matchExpressions",[]):
        k,op,options=expr["key"],expr["operator"],expr.get("values",[])
        need((op in ("In","NotIn") and options) or (op in ("Exists","DoesNotExist") and not options),"operator")
        hits.append(dict(In=labels.get(k) in options,NotIn=labels.get(k) not in options,
                         Exists=k in labels,DoesNotExist=k not in labels)[op])
    return all(hits)

def policies(files,cfg,peers):
    first=parse(files["create.json"])
    need(first==parse(files["reread.json"]),"re-read-before-delete")
    m=first["metadata"]
    uid,rv,name=m["uid"],m["resourceVersion"],m["name"]
    policy=cfg["policy"]
    need(re.fullmatch(UUID,uid) and rv and first["kind"]==policy["kind"] and first["apiVersion"]==policy["apiVersion"] and
         all(m[k]==v for k,v in policy["metadata"].items()) and not m.get("ownerReferences") and
         not m.get("deletionTimestamp") and policy["spec"]==first["spec"],"intervention")
    target=first["spec"]["podSelector"]
    need([r for r,p in peers.items() if p["namespace"]==A and matches(target,p["labels"])]==["target"],"selectivity")
    need(parse(files["delete.json"])==dict(apiVersion="v1",kind="DeleteOptions",
         preconditions=dict(uid=uid,resourceVersion=rv)),"delete-preconditions")
    response=parse(files["response.json"])
    if response["kind"]=="Status":
        need(response["status"]=="Success" and response.get("details",{}).get("uid",uid)==uid,"delete-response")
    else:
        need(response["kind"]=="NetworkPolicy" and response["metadata"]["uid"]==uid and
             response["metadata"]["name"]==name and response["spec"]==first["spec"],"delete-response")
    checks=lines(files["policies.jsonl"])
    need([(s["stage"],s["namespace"]) for s in checks]==[(m,n) for m in STAGES for n in (A,U)],"policy-census")
    counts=[]
    for space in (A,U):
        base=parse(files[space+".base.json"])
        need(base["space"]==space and base["rv"].isdigit(),"inventory")
        previous=base["items"]
        counts.append(len(previous))
        need(len({i["uid"] for i in previous})==len({i["name"] for i in previous})==len(previous),"duplicates")
        for item in previous:
            need(re.fullmatch(UUID,item["uid"]) and item["uid"]!=uid and item["name"]!=name and item["rv"] and
                 item["applies"] is False and not any(matches(item["selector"],p["labels"]) for p in peers.values()
                                                      if p["namespace"]==space),"other-applicable-policy")
        last=int(base["rv"])
        for c in checks:
            if c["namespace"]!=space:continue
            need(c["others"]==[[i["uid"],i["rv"]] for i in previous] and int(c["rv"])>=last,"inventory-changed")
            last=int(c["rv"])
            active=space==A and c["stage"] in ("active","middle","last")
            need(c["selected"]==([dict(uid=uid,rv=rv,name=name,selector=target,applies=True)] if active else []),"selected")
        events=lines(files[space+".changes.jsonl"])
        need([e["type"] for e in events]==(["ADDED","DELETED"] if space==A else []),"policy-watch")
        if space==A:
            need(all(e["uid"]==uid and e["ns"]==space and e["name"]==name and e["spec"]==first["spec"] for e in events)
                and events[0]["rv"]==rv and int(base["rv"])<int(rv)<int(events[1]["rv"])<=last,"policy-continuity")
    return dict(uid_sha256=sha(uid.encode()),selector_members=1,other_unselected=counts,uid_and_rv_delete=True,
                observed_changes=["ADDED","DELETED"])

def chrono(stamp,offsets):
    need(len(stamp)==3 and all(type(t) is int and t>0 for t in stamp),"clock-type")
    lo,u,hi=stamp
    need(lo<=hi<=lo+SKEW,"clock-bracket")
    offsets.extend((u-hi,u-lo))
    return lo

def markers(files,peers,offsets):
    rows=lines(files["markers.jsonl"])
    tags=["create_begin","create_end","delete_begin","delete_end","stop","stop","stop"]
    actors=["client"]*5+["witness","target"]
    need(len(rows)==len(tags),"markers")
    times=[]
    for i,(tag,uid,left,right) in enumerate(rows):
        need(tag==tags[i] and peers[actors[i]]["uid"]==uid,"marker-actor")
        chrono(left,offsets)
        chrono(right,offsets)
        need(left[2]<=right[0] and (not times or left[0]>times[-1][1]),"marker-time")
        times.append((left[0],right[2]))
    lo,hi,before,after=times[0][1],times[1][0],times[2][1],times[3][0]
    need(hi+60*SEC<=before and after+15*SEC<=times[4][0],"short-window")
    return (lo,hi,before,after),{k:p for k,p in zip(actors[4:],times[4:])}

def chunk(item):
    _,n,enc=item
    need(type(n) is int and 0<n<=32 and len(enc)<16_384,"chunk")
    z=zlib.decompressobj()
    raw=z.decompress(base64.b64decode(enc,validate=True),65_536)
    need(z.eof and not z.unused_data and not z.unconsumed_tail,"compression")
    out=parse(raw)
    need(len(out)==n,"record-count")
    return out

def probes(files,peers,cfg,boot,stops,offsets):
    matrix={k:[] for k in FLOWS}
    seen={}
    handled={}
    time_namespaces=set()
    for role,peer in peers.items():
        events=lines(files[role+".log"])
        start=events[0]
        real=start[5]
        time_namespaces.add(real[1])
        need(start[:5]==["start",cfg["run"],role,peer["uid"],peer["ip"]] and real[0]==boot
             and re.fullmatch(r"time:\[[0-9]+\]",real[1]),"start-identity")
        t0=start[6]
        destinations=({"target":[peers["target"]["ip"],peers["target"]["uid"]],
                       "witness":[peers["witness"]["ip"],peers["witness"]["uid"]]}
                      if role=="client" else {role:["127.0.0.1",peer["uid"]]})
        need(start[7]==destinations,"peer-binding")
        streams=list(destinations) if role=="client" else [role+"_health"]
        samples=[]
        deliveries=[]
        baseline=[]
        for item in events[1:-1]:
            if item[0]=="samples":samples.extend(chunk(item))
            elif item[0]=="served":deliveries.extend(chunk(item))
            elif item[0]=="baseline":baseline.append(item[1])
            else:raise Rejected("extra-events")
        kind,count,inbound,stopped,ending=events[-1]
        need(kind=="end" and stopped is True and count==len(samples) and inbound==len(deliveries) and
             stops[role][0]<=chrono(ending,offsets) and len(baseline)==1 and
             (role!="client" or not deliveries),"incomplete-log")
        for entry in deliveries:
            tag,ip,port,received,sent,done=entry
            need(tag not in handled and type(done) is bool and t0<=received<=sent<=ending[0],"server-log")
            handled[tag]=(role,ip,port,received,done)
        previous=-1
        for seq,*series in samples:
            need(type(seq) is int and previous<seq<720 and len(series)==len(streams),"tick")
            previous=seq
            for key,entry in zip(streams,series):
                dest=key.split("_")[0]
                typ="health" if key.endswith("_health") else "client"
                tag=f"{cfg['run']}/{dest}/{typ}/{seq}"
                start=chrono(entry[:3],offsets)
                end,port,status,mark=entry[3:]
                need(type(end) is int and t0+seq*TICK<=start and entry[2]<=end<=ending[0] and
                     type(port) is int and 0<port<=65535 and status in ("ok","timeout","refused","invalid","late","io"),"trace")
                if status=="ok":
                    need(end-start<=LIMIT and mark==sha((peers[dest]["uid"]+" "+tag+"\n").encode())[:32],"http-reply")
                if status=="timeout":need(end-start>=LIMIT,"early-timeout")
                if status in ("timeout","refused"):need(mark=="","unexpected-body")
                need(tag not in seen and (not matrix[key] or matrix[key][-1]["end"]<=start),"overlap")
                row=dict(seq=seq,start=start,end=end,port=port,status=status,role=dest,
                         src="127.0.0.1" if typ=="health" else peers["client"]["ip"],received=False)
                seen[tag]=row
                matrix[key].append(row)
        for key in streams:
            history=[x for x in matrix[key] if x["seq"]<=baseline[0]]
            need(len(history)>=8 and history[-1]["seq"]==baseline[0] and
                 all(x["status"]=="ok" for x in history[-8:]),"baseline-signal")
    need(len(time_namespaces)==1,"time-namespace")
    for tag,(role,ip,port,rx,ok) in handled.items():
        need(tag in seen,"unknown-request")
        r=seen[tag]
        need((role,ip,port)==(r["role"],r["src"],r["port"]) and rx>=r["start"],"server-route")
        if r["status"]=="ok":need(ok and rx<=r["end"],"server-success")
        r["received"]=True
    need(all(r["received"] for r in seen.values() if r["status"]=="ok"),"client-only-reply")
    return matrix

def five(rows,status):
    for i in range(len(rows)-4):
        seq=rows[i:i+5]
        if all(r["status"] in status for r in seq) and seq[-1]["seq"]==seq[0]["seq"]+4:return seq
    return []

def reduce(matrix,t):
    lo,hi,before,after=t
    def elapsed(x,a,b):return [x-b,x-a] if x is not None else None
    def count(rows):return dict(Counter(r["status"] for r in rows))
    out={}
    maintained=True
    restored=True
    for key in FLOWS:
        rows=matrix[key]
        pre=[r for r in rows if r["end"]<=lo][-5:]
        need(five(pre,{"ok"}) and lo-pre[-1]["end"]<=GAP,"baseline")
        def select(a,b):
            seq=[r for r in rows if a<=r["start"] and r["end"]<=b]
            need(seq and seq[0]["start"]-a<=GAP and b-seq[-1]["end"]<=GAP,"window-edge")
            return seq
        active=select(hi,hi+60*SEC)
        post=select(after,after+15*SEC)
        allrows=[r for r in rows if pre[0]["start"]<=r["start"]<=post[-1]["start"]]
        gaps=[b["start"]-a["start"] for a,b in zip(allrows,allrows[1:])]
        need(allrows[-1]["seq"]-allrows[0]["seq"]==len(allrows)-1 and max(gaps)<=GAP,"cadence-gap")
        need(all(r["status"] in ("ok","timeout","refused") for r in allrows),"invalid-probe")
        rec=five(post,{"ok"})
        recovery=elapsed(rec[-1]["end"],before,after) if rec else None
        if key!="target":maintained &= all(x["status"]=="ok" for x in allrows)
        restored &= bool(rec) and all(x["status"]=="ok" for x in post if x["seq"]>=rec[-1]["seq"])
        out[key]=dict(pre_ok=5,window_n=len(active),window=count(active),recovery_n=len(post),recovery=count(post),
                      restored_five_ns=recovery,max_gap_ns=max(gaps),all_received_60s=sum(x["received"] for x in active))
        if key=="target":
            bad={"timeout","refused"}
            first=next((x for x in active if x["status"] in bad),None)
            run=five(active,bad)
            full=[x for x in allrows if hi<=x["start"] and x["end"]<=before]
            tail=[x for x in full if run and x["seq"]>=run[0]["seq"]]
            last_ok=next((x["end"] for x in reversed(full) if x["status"]=="ok"),None)
            remaining_ok=sum(x["status"]=="ok" for x in tail)
            received=sum(x["received"] for x in tail)
            loss=dict(first_failure_ns=elapsed(first["end"],lo,hi) if first else None,
                      first_of_five_ns=elapsed(run[0]["start"],lo,hi) if run else None,
                      confirmation_ns=elapsed(run[-1]["end"],lo,hi) if run else None,
                      last_complete_success_ns=elapsed(last_ok,lo,hi),responses_since_five=remaining_ok,
                      requests_seen_at_target_since_five=received,all_failures_observed=len(tail))
            sustained=bool(run) and not remaining_ok and not received
    if not maintained:verdict,reason="FAILED","CONTROL_DISRUPTED"
    elif not restored:verdict,reason="FAILED","RESTORATION_NOT_SUSTAINED"
    elif not sustained:verdict,reason="FAILED","NO_STABLE_SELECTIVE_LOSS"
    else:verdict,reason="OBSERVED","REVERSIBLE_SELECTIVE_HTTP_LOSS"
    return dict(verdict=verdict,reason=reason,controls_continuous=maintained,restored=restored,flows=out,loss=loss,
                creation_bracket_ns=hi-lo,deletion_bracket_ns=after-before,minimum_exposure_ns=before-hi)

def check(files,trusted):
    manifest(files,trusted)
    cfg=parse(files["render.json"])
    render_check(cfg)
    status=parse(files["status.json"])
    need(status["stage"]=="collected" and status["exit"]==0 and status["scope"] is True and
         status["render_sha256"]==sha(files["render.json"]),"completion")
    ids=[status[k] for k in ("namespace","client_namespace","cluster","boot","node")]
    need(all(re.fullmatch(UUID,v) for v in ids) and len(set(ids))==5,"scope")
    peers=identities(files,cfg)
    intervention=policies(files,cfg,peers)
    offsets=[]
    t,stops=markers(files,peers,offsets)
    matrix=probes(files,peers,cfg,status["boot"],stops,offsets)
    span=max(offsets)-min(offsets)
    need(span<=SKEW,"clock-spread")
    return dict(schema="trg.p2.intervention.report/1",run=cfg["run"],manifest_sha256=trusted,
                scope_sha256=sha("|".join(ids).encode()),image_digest=cfg["image"].split("@")[-1],
                render_sha256=status["render_sha256"],clock_span_ns=span,policy=intervention,
                historical_units=0,controller_tested=False,scope="HTTP_ONLY",packet_rule_attribution="INCONCLUSIVE",
                **reduce(matrix,t))

def read(path):
    if path.is_dir():
        need(all(p.is_file() and not p.is_symlink() for p in path.iterdir()),"directory")
        return {p.name:p.read_bytes() for p in path.iterdir()}
    need(path.stat().st_size<=450*1024,"tar-limit")
    out={}
    with tarfile.open(path,"r:") as tf:
        folders=set()
        for item in tf:
            if item.isdir():continue
            bits=item.name.split("/")
            need(item.isfile() and len(bits)==2 and re.fullmatch(r"trg32-p2-[0-9]{2}",bits[0]) and
                 item.size<350_000 and bits[1] not in out,"tar-member")
            folders.add(bits[0])
            out[bits[1]]=tf.extractfile(item).read()
        need(folders=={parse(out["render.json"])["run"]},"tar-name")
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("archive",type=Path)
    p.add_argument("--manifest-sha",required=True)
    arg=p.parse_args()
    try:
        result=check(read(arg.archive),arg.manifest_sha)
    except Exception as exc:
        print(json.dumps(dict(verdict="INCONCLUSIVE",reason=str(exc) if isinstance(exc,Rejected) else type(exc).__name__,
                              packet_rule_attribution="INCONCLUSIVE")))
        raise SystemExit(3)
    print(json.dumps(result,indent=2,sort_keys=True))
    raise SystemExit(0 if result["verdict"]=="OBSERVED" else 1)
