"""Relecture P1/P4 uniquement. Aucun client Kubernetes, Docker ou CRI."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

NS=10**9
GAP=750_000_000
EPS=5_000_000
HEX=re.compile("[0-9a-f]{64}")
ID=re.compile("[a-zA-Z0-9_.-]{1,253}")


def need(x,reason):
    if not x:
        raise ValueError(reason)


def number(n):
    return type(n) is int and n>0


def unique(items):
    d=dict(items)
    need(len(d)==len(items),"duplicate")
    return d


def context(d):
    p=d["plan"]
    need(p["namespace"]=="trg31-protected" and p["backend"] in "ABC" and
         len(p["backend"])==1 and p["action"]=="evict" and p["state"]=="REVOKED","scope")
    need(re.fullmatch(r"[a-z0-9._:/-]+@sha256:[0-9a-f]{64}",p["image"]),"image")
    for k in ("assessment_uid","workload_uid","run","boot"):
        need(ID.fullmatch(p[k]),"identity")
    need(number(p["generation"]) and p["generation"]<2**64,"generation")
    need(number(p["t0_lo"]) and number(p["t0_hi"]) and p["t0_lo"]<=p["t0_hi"],"decision")
    need(len(set(p["nodes"]))==len(p["nodes"])==2 and all(ID.fullmatch(n) for n in p["nodes"]),"nodes")
    need(type(p["horizon_s"]) is int and p["horizon_s"]>=120 and
         type(p["cap_s"]) is int and p["cap_s"]>=p["horizon_s"]+1,"horizon")
    need(1<=len(p["initial"])<=2 and len({x["uid"] for x in p["initial"]})==len(p["initial"])
         and len({x["cid"] for x in p["initial"]})==len(p["initial"]),"initial")
    return p


def endpoints(rows,active,t0):
    """Chaque absence doit être établie par prélèvement, y compris au dernier instant."""
    last=first=confirmation=ever=None
    episodes=[]
    present=False
    for r in rows:
        a,b=r["lo"],r["hi"]
        seen=any(active(x) for x in r["items"])
        if seen:
            first=confirmation=None
            last=[a,b]
            if not present:
                episodes.append({"first":[a,b],"last":[a,b],"first_absence":None})
            episodes[-1]["last"]=[a,b]
        elif a>=t0:
            if present:
                episodes[-1]["first_absence"]=[a,b]
            if first is None:
                first=[a,b]
            if a-first[1]>=NS and confirmation is None:
                confirmation=[a,b]
                if ever is None:
                    ever=confirmation
        present=seen
    return dict(first_confirmation=ever,confirmation=confirmation,last_presence=last,
                final_absence=first,right_censored=confirmation is None,
                end_interval=[last[0],first[1]] if last and confirmation else None,
                episodes=episodes,last_state="present" if present else "absent")


def replay(d):
    p=context(d)
    cut=p["t0_hi"]
    initial={x["uid"]:x["cid"] for x in p["initial"]}
    need(all(ID.fullmatch(u) and HEX.fullmatch(cid) for u,cid in initial.items()),"initial_id")
    ids={};containers={}
    cpu={};increments=[];processes=set();seen_pids={}
    frames={("api",""):[]}
    for node in p["nodes"]:
        for stream in ("cri","linux"):
            frames[stream,node]=[]
    for r in d["frames"]:
        k=r["stream"],r["node"]
        need(k in frames,"scope")
        rows=frames[k]
        need(type(r["seq"]) is int and r["seq"]==len(rows)+1 and r["valid"] is True,"missing_sample")
        need(r["run"]==p["run"] and r["boot"]==p["boot"],"foreign_run")
        a,b=r["lo"],r["hi"]
        need(number(a) and number(b) and a<=b<=a+GAP and b<=cut+p["cap_s"]*NS+GAP,"interval")
        need(not rows or rows[-1]["hi"]<=a and 0<b-rows[-1]["hi"]<=GAP,"discontinuity")
        need(isinstance(r["items"],list),"items")
        rows.append(r)
    for k,rr in frames.items():
        need(rr and rr[0]["hi"]<p["t0_lo"] and rr[-1]["lo"]>=cut,"coverage")
    # UID bindings may arrive in the next API list. A UID never observed in
    # a verified ownership chain cannot be silently assigned to this target.
    for r in frames["api",""]:
        need(r["workload_uid"]==p["workload_uid"] and r["selector"]=="target" and r["list_rv"],"deployment")
        seen=set()
        for x in r["items"]:
            u=x["uid"]
            need(ID.fullmatch(u) and ID.fullmatch(x["name"]) and u not in seen and x["image"]==p["image"] and
                 x["node"] in [*p["nodes"],""] and x["rv"] and ID.fullmatch(x["rs_uid"]) and
                 x["workload_uid"]==p["workload_uid"] and x["target"]=="target" and
                 x["phase"] in ("Pending","Running","Succeeded","Failed","Unknown"),"api_binding")
            seen.add(u)
            prev=ids.get(u)
            identity=(x["name"],x["rs_uid"],x["node"])
            need(not prev or prev[:2]==identity[:2] and prev[2] in ("",identity[2]),"uid_drift")
            ids[u]=identity
    for stream in ("cri","linux"):
        for node in p["nodes"]:
            for r in frames[stream,node]:
                seen=set()
                for x in r["items"]:
                    u,cid=x["uid"],x["cid"]
                    need(u in ids and ids[u][2]==node and HEX.fullmatch(cid) and cid not in seen,"runtime_binding")
                    seen.add(cid)
                    if stream=="cri":
                        need(x["image"]==p["image"] and x["name"]==ids[u][0] and x["container"]=="app","cri_image")
                        need(containers.setdefault(cid,(u,node))==(u,node),"cid_reused")
                        continue
                    need(containers.get(cid)==(u,node),"linux_without_cri")
                    cg,leaf=x["pod_cgroup"],x["app_cgroup"]
                    need(number(cg) and number(leaf) and cg!=leaf and x["procs"],"cgroup")
                    need(seen_pids.setdefault(("cg",cid),(cg,leaf))==(cg,leaf),"cgroup_drift")
                    unique_pids=set()
                    for q in x["procs"]:
                        pid,start,ticks=q["pid"],q["start"],q["ticks"]
                        need(number(pid) and number(start) and type(ticks) is int and ticks>=0 and
                             pid not in unique_pids and q["role"] in ("pid1","descendant"),"proc")
                        unique_pids.add(pid)
                        key=node,pid,start
                        need(seen_pids.setdefault(key,cid)==cid,"process_moved")
                        if q["role"]=="pid1":
                            need(seen_pids.setdefault(("pid1",cid),key)==key,"pid1_reused")
                        processes.add((node,pid,start))
                        if key in cpu:
                            prev,old=cpu[key]
                            need(ticks>=old,"cpu_regression")
                            if prev>=cut and ticks>old:
                                increments.append((u,cid,ticks-old))
                        cpu[key]=r["lo"],ticks
    for u,cid in initial.items():
        need(containers.get(cid)==(u,ids[u][2]),"initial_binding")
        for k in [("api",""),("cri",ids[u][2]),("linux",ids[u][2])]:
            pre=[r for r in frames[k] if r["hi"]<p["t0_lo"]]
            need(pre and p["t0_lo"]-pre[-1]["hi"]<=GAP and any(
                x["uid"]==u and (x["phase"]=="Running" if k[0]=="api" else x["cid"]==cid)
                and (k[0]!="linux" or any(q["role"]=="pid1" for q in x["procs"]))
                for x in pre[-1]["items"]),"missing_initial")
    def initial_only(x):
        return x["uid"] in initial and ("cid" not in x or initial[x["uid"]]==x["cid"])
    results={}
    for i,((stream,node),rr) in enumerate(frames.items()):
        results[str(i)]=dict(stream=stream,samples=len(rr),last_lo=rr[-1]["lo"],last_hi=rr[-1]["hi"],
            initial=endpoints(rr,initial_only,cut),global_end=endpoints(rr,lambda _:True,cut))
    def combined(mode):
        parts=[v[mode] for v in results.values()]
        full=all(x["confirmation"] for x in parts)
        conf=max(x["confirmation"][1] for x in parts) if full else None
        e=[x["end_interval"] for x in parts if x["end_interval"]]
        return dict(confirmed=full,confirmed_hi=conf,end_interval=[max(y[0] for y in e),max(y[1] for y in e)] if full and e else None)
    first,global_end=combined("initial"),combined("global_end")
    deadline=(first["confirmed_hi"]+p["horizon_s"]*NS if first["confirmed_hi"] else None)
    last=min(v["last_lo"] for v in results.values())
    covered=bool(deadline and last>=deadline)
    complete=covered and global_end["confirmed"] and global_end["confirmed_hi"]<=last
    admissions=d.get("admissions",[])
    for r in admissions:
        need(r["run"]==p["run"] and number(r["hi"]) and r["operation"]=="CREATE" and r["namespace"]==p["namespace"]
             and r["workload_uid"]==p["workload_uid"] and r["image"]==p["image"] and
             number(r["lo"]) and r["hi"]>=r["lo"] and type(r["allowed"]) is bool and ID.fullmatch(r["request_uid"]),"admission")
    need(len(set(r["request_uid"] for r in admissions))==len(admissions),"admission_duplicate")
    # No association by name alone. An admission request UID is not a Pod UID.
    admitted=[r for r in admissions if r["lo"]>=cut]
    runtime_after={(x["uid"],x["cid"]) for (s,n),rr in frames.items() if s=="linux"
                   for r in rr if r["lo"]>cut for x in r["items"]}
    details=[]
    for cid,(uid,node) in sorted(containers.items()):
        z=endpoints(frames["linux",node],lambda x:x["cid"]==cid,cut)
        details.append(dict(instance="initial" if initial.get(uid)==cid else
                            "restart" if uid in initial else "replacement",after=(uid,cid) in runtime_after,
                            ticks_after=sum(t for u,c,t in increments if c==cid),linux=z))
    return dict(streams=results,initial=first,global_end=global_end,instances=details,
                distinct_uids=len(ids),additional_uids=len(set(ids)-set(initial)),
                api_new_running_after=sum(any(x["uid"]==u and x["phase"]=="Running"
                    for r in frames["api",""] if r["lo"]>cut for x in r["items"]) for u in set(ids)-set(initial)),
                linux_new_uid_after=len({u for u,c in runtime_after if u not in initial}),
                distinct_processes=len(processes),post_cpu_ticks=sum(t for u,c,t in increments),
                admitted_after=sum(r["allowed"] for r in admitted),denied_after=sum(not r["allowed"] for r in admitted),
                admission_observed=bool(admitted),network="unmeasured",useful_work="unmeasured",
                last_common_lo=last,deadline=deadline,horizon_covered=covered,right_censored=not complete,
                cap_observed=last>=cut+p["cap_s"]*NS)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input",type=Path)
    parser.add_argument("--seal",required=True)
    parser.add_argument("--network",type=Path)
    parser.add_argument("--network-seal")
    opt=parser.parse_args()
    try:
        raw=opt.input.read_bytes()
        need(hashlib.sha256(raw).hexdigest()==opt.seal,"seal")
        d=json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:need(False,"constant"))
        result=replay(d)
        if opt.network or opt.network_seal:
            need(opt.network and opt.network_seal,"network_seal")
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            from service import responses
            result["network"]=responses(d,opt.network,opt.network_seal)
            result["useful_work"]="paired_reply" if result["network"]["paired_replies_after"] else "not_observed" 
    except (ValueError,TypeError,KeyError,OSError,AttributeError,IndexError) as err:
        print(json.dumps({"quality":"inconclusive","reason":str(err) if type(err)is ValueError and re.fullmatch("[a-z0-9_]+",str(err)) else type(err).__name__}))
        return 2
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 1 if result["right_censored"] else 0


if __name__=="__main__":
    sys.exit(main())
