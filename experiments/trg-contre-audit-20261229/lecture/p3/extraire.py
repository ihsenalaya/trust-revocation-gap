"""Projection sans identifiants. Arguments lecture3, ancien, continuation, sortie CSV neuve."""
from datetime import datetime
import csv, gzip, hashlib, io, json, statistics, sys, zipfile
from collections import defaultdict
from pathlib import Path

NS=10**9
ZIP="7564c994a3ee4de2c326f2547d165190946bad6fabf69578ad65ced79a168d1c"
def check(ok, detail):
    if not ok:
        raise ValueError(detail)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def union_ns(items):
    total=0
    prev=0
    for a,b in sorted(items):
        check(a<=b,"chronologie")
        total+=max(0,b-max(a,prev))
        prev=max(prev,b)
    return total

def extract(root,rel,pins,modern):
    def records(key):
        p=root/key
        if key in pins:
            check(digest(p)==pins[key],"empreinte")
        else:
            check(not modern and key.endswith("-transport.jsonl"),"preuve absente")
        with (gzip.open(p,'rb') if key.endswith('.gz') else p.open("rb")) as f:
            return [json.loads(l)for l in f]
    def log(k):
        return records("logs/"+rel+"-"+k+".jsonl")
    x=records("raw/"+rel+"/p3.jsonl.gz")
    r,=log("result")
    atoms=r["artifacts"]
    m=r["metrics"]
    bar,=[a for a in x if a["name"]=="barrier"]
    post=[a for a in x if a["seq"]>bar["seq"]]
    obs=[a for a in x if a["name"]=="metrics" and a["seq"]<bar["seq"]][-1:]+[a for a in post if a["name"]=="metrics"]
    lo,hi=[a["end"]["mono_ns"]for a in (obs[0],obs[-1])]
    lu,hu=[a["end"]["utc_ns"]for a in (obs[0],obs[-1])]
    check((lo,hi)==(m["start_ns"],m["end_ns"]) and len(atoms)==r["size"],"fenêtre")
    def delta(k,phase=None):
        def read(a):
            vals=[v for label,v in a["result"].items() if label.partition("{")[0]==k and
                  (phase is None or 'phase="'+phase+'"' in label)]
            return sum(vals) if vals else None
        a,b=read(obs[0]),read(obs[-1])
        check(a is not None and b>=a,"compteur "+k)
        return b-a
    z=dict(block=r["block"],size=r["size"],workers=r["workers"],window=(hi-lo)/NS,
           cpu=delta("process_cpu_seconds_total"),spread=r["spread_s"])
    for k,j in (("queue","queue"),("work","work")):
        name="workqueue_"+k+"_duration_seconds"
        z[j]=delta(name+"_sum")
        z[j+"_n"]=int(delta(name+"_count"))
    for j,k in (("source","collector"),("verify","verification"),("status","status_update"),("recon","reconcile_total")):
        z[j]=delta("trustgap_reconcile_phase_duration_seconds_sum",k)
        check(abs(z[j]-m["phases"][k]["total_s"])<1e-8,"phase")
        z[j+"_n"]=int(delta("trustgap_reconcile_phase_duration_seconds_count",k))
    z["throttle_samples"]=sum(any(k.startswith("rest_client_rate_limiter_duration_seconds")for k in a["result"])for a in obs)
    z["rss"]=m["rss_peak_bytes"]/2**20
    z["requeues"]=int(m["retries"])
    z["errors"]=int(m["errors"])
    z["depth"]=m["queue_depth_peak"]
    z["utc_tail3"]=int(all(next(a for a in reversed(post)if a["name"]==k)["start"]["utc_ns"]>=
                       max(t["t0_ns"]+round(t["verified_s"]*NS)for t in atoms)+3*NS for k in ("pods","assessments","deployments")))
    origin=min(a["t0_ns"]for a in atoms)
    finish=[a["t0_ns"]+round(a["verified_s"]*NS)for a in atoms]
    z["first_retained_s"]=(min(finish)-origin)/NS
    pods=[(a,{p["slot"]for p in a["result"]})for a in post if a["name"]=="pods"]
    early=[]
    for atom in atoms:
        start=last=None
        for a,present in pods:
            end=a["end"]["mono_ns"]
            if last is not None and end-last>750000000:
                start=None
            last=end
            if atom["slot"]in present or a["status"]!="OK":
                start=None
                continue
            if start is None:
                start=end
            if a["start"]["mono_ns"]-start>=NS:
                early.append(max(a["end"]["utc_ns"],atom["t0_ns"]+round(NS*max(atom["state_seen_s"],atom["scale_seen_s"]))))
                break
    check(len(early)==len(finish) and all(u<=v for u,v in zip(early,finish)),"première confirmation")
    z["first_s"]=(min(early)-origin)/NS
    z["first_all_s"]=(max(early)-origin)/NS
    z["revised"]=sum(u<v for u,v in zip(early,finish))
    z["revised_after10"]=sum(u<=atom["t0_ns"]+10*NS<v for u,v,atom in zip(early,finish,atoms))
    z["early10"]=sum(u<=atom["t0_ns"]+10*NS for u,atom in zip(early,atoms))
    z["last_s"]=(max(finish)-origin)/NS
    z["tail_s"]=(min(next(a for a in reversed(post)if a["name"]==k)["start"]["utc_ns"]for k in ("pods","assessments","deployments"))-max(finish))/NS
    byid={a["event_id"]:a for a in post}
    ref=max(byid[q[k]]["end"]["mono_ns"]for q in atoms for k in ("scale_event","state_event","api_event"))
    z["mono_tail"]=(min(next(a for a in reversed(post)if a["name"]==k)["start"]["mono_ns"]for k in ("pods","assessments","deployments"))-ref)/NS
    for s in (5,10,20,30,60):
        z["c"+str(s)]=sum(a["verified_s"]<=s for a in atoms)
    for k in ("first_read_s","scale_seen_s","verified_s"):
        z["sum_"+k]=sum(a[k]for a in atoms)
    z["unordered"]=sum(not 0<=a["first_read_s"]<=a["scale_seen_s"]<=a["verified_s"]for a in atoms)
    z["reappeared"]=sum(a["reappearances"]>0 for a in atoms)
    z["replaced"]=sum(bool(a["replacements"])for a in atoms)
    z["late_reappeared"]=sum(a["reappearances"]>0 and a["verified_s"]>10 for a in atoms)
    # Bornes UTC des en-têtes en 1.x. Horloge monotone commune en 2.2.
    t=log("transport")
    seq=[a["sequence"]for a in t]
    check(len(set(seq))==len(seq),"séquences")
    z["missing"]=max(seq)-len(seq)
    left,right=(lo,hi) if modern else (lu,hu)
    def ts(a):
        return (a["start_clock_mono_ns"],a["headers_clock_mono_ns"])if modern else (a["start_ns"],a["headers_ns"])
    calls=[a for a in t if left<=ts(a)[0]<=ts(a)[1]<=right]
    z["api_n"]=len(calls)
    z["api_busy"]=union_ns(map(ts,calls))/NS
    z["api"]=sum(a["elapsed_mono_ns"]for a in calls)/NS
    z["api_fail"]=sum(bool(a["failed"])for a in calls)
    for code in (409,429):
        z["code"+str(code)]=sum(a["code"]==code for a in calls)
    puts=[a for a in calls if a["method"]=="PUT"and a["path"].endswith("/status")]
    z["puts_n"]=len(puts)
    z["puts"]=sum(a["elapsed_mono_ns"]for a in puts)/NS
    z["patches"]=sum(a["method"]=="PATCH"for a in calls)
    z["evictions"]=sum(a["path"].endswith("/eviction")for a in calls)
    z["other_codes"]=sum(a["code"]not in (200,201,409,429)for a in calls)
    z["eviction404"]=sum(a["code"]==404 and a["path"].endswith("/eviction")for a in calls)
    z["conflicts"]=sum(a["code"]==409 for a in puts)
    z["http409"]=sum(a["elapsed_mono_ns"]for a in puts if a["code"]==409)/NS
    if not modern:
        z["legacy_transport_sha256"]=pins.get("logs/"+rel+"-transport.jsonl") or digest(root/("logs/"+rel+"-transport.jsonl"))
        return z
    # Appariement de bout en bout en 2.2. Aucune imputation aux appels échoués.
    name="logs/"+rel+"-operator.log"
    check(digest(root/name)==pins[name],"journal")
    z["cancel_lines"]=z["cancel_inside"]=z["cancel_border"]=0
    for line in (root/name).read_text(encoding="utf-8").splitlines():
        if "rate limiter Wait returned an error: context canceled" in line:
            v=int(datetime.fromisoformat(line.split()[0]).timestamp())*NS
            z["cancel_lines"]+=1
            if lu<=v and v+NS<=hu:
                z["cancel_inside"]+=1
            elif v<hu and lu<v+NS:
                z["cancel_border"]+=1
    qs=defaultdict(list)
    for a in log("status"):
        if lo<=a["mono_ns"]<=hi:
            qs[a["reconcile_id"]].append(a)
    for a in puts:
        qs[a["reconcile_id"]].append(a)
    triples=[]
    z["status_failed"]=0
    z["status409"]=0
    z["status409_n"]=0
    z["status_unpaired"]=0
    for group in qs.values():
        u=[a for a in group if a.get("phase")=="request"]
        v=[a for a in group if a.get("phase")=="response"]
        w=[a for a in group if a.get("method")=="PUT"]
        if not (u or v or w):
            continue
        if len(u)!=1 or len(v)!=1 or len(w)!=1 or v[0]["failed"]or w[0]["code"]!=200:
            z["status_failed"]+=sum(a["failed"]for a in v)
            if len(u)==len(v)==len(w)==1 and w[0]["code"]==409:
                z["status409"]+=(v[0]["mono_ns"]-u[0]["mono_ns"])/NS
                z["status409_n"]+=1
            z["status_unpaired"]+=1
            continue
        a,b=u[0]["mono_ns"],v[0]["mono_ns"]
        i,j=ts(w[0])
        check(a<=i<=j<=b,"bornes status")
        triples.append((a,i,j,b))
    z["matched"]=len(triples)
    z["pre"]=sum(i-a for a,i,j,b in triples)/NS
    z["wire"]=sum(j-i for a,i,j,b in triples)/NS
    z["post"]=sum(b-j for a,i,j,b in triples)/NS
    z["pre_busy"]=union_ns((a,i)for a,i,j,b in triples)/NS
    z["wire_busy"]=union_ns((i,j)for a,i,j,b in triples)/NS
    z["pre_wire_overlap"]=z["pre_busy"]+z["wire_busy"]-union_ns((a,j)for a,i,j,b in triples)/NS
    z["busy_status"]=union_ns((a,b)for a,i,j,b in triples)/NS
    src=records("raw/"+rel+"/source/access.jsonl")
    joins={a["request_id"]:a["reconcile_id"]for a in log("collector")if not a["failed"]}
    events={a["event_id"]:a for a in src if a["route"]=="revoke"}
    links=defaultdict(list)
    for a in src:
        if a["route"]=="get"and a["record"]["statement"]["status"]=="revoked":
            links[a["subject"]].append(a)
    z["linked"]=z["read_link"]=z["patch_link"]=z["total_link"]=0
    for atom in atoms:
        key=events[atom["source_event"]]["subject"]
        get=min(links[key],key=lambda a:a["end"]["mono_ns"])
        rid=joins.get(get["request_id"])
        patch=[a for a in calls if rid and a["reconcile_id"]==rid and a["method"]=="PATCH"and
               a["code"]==200 and a["path"].endswith("/deployments/p3-"+atom["slot"])]
        if len(patch)!=1:
            continue
        h=patch[0]
        read=get["end"]["utc_ns"]-atom["t0_ns"]
        delay=h["headers_ns"]-atom["t0_ns"]
        if not (get["end"]["mono_ns"]<=ts(h)[0]and 0<=read<=delay<=round(atom["verified_s"]*NS)):
            continue
        check(read==round(atom["first_read_s"]*NS),"première lecture")
        z["linked"]+=1
        z["read_link"]+=read/NS
        z["patch_link"]+=delay/NS
        z["total_link"]+=atom["verified_s"]
    return z
def main(lecture,ancien,continuation,sortie):
    p=lecture/"reference/controle-trg-kind-verification-22.zip"
    check(digest(p)==ZIP,"archive")
    with zipfile.ZipFile(p)as f:
        def rows(k):
            return list(csv.DictReader(io.TextIOWrapper(f.open("export/"+k+".csv"),encoding="utf-8")))
        attempts={a["attempt"]:a for a in rows("attempts") if a["stage"]=="main"and a["trial"].startswith("p3-")}
        keys=defaultdict(dict)
        for t in rows("proofs"):
            keys[t["attempt"]][t["proof"]]=t["sha256"]
    out=[]
    for root in (continuation,ancien):
        for d in sorted((root/"raw").glob("*/p3.jsonl.gz")):
            key=d.parent.name
            a=attempts.get(key)
            modern=(root==continuation)
            pins=keys[key]
            if not a:
                check(modern and key.startswith("supplementary-supp-p3-"),"inconnu")
                group="control"
            elif a["status"]=="invalid":
                check(not modern and digest(d)==a["raw_sha256"],"invalidité")
                continue
            else:
                group="main"
                check(a["status"]=="ok","statut")
                if not modern:
                    pins.update({a[k]:a[k+"_sha256"]for k in ("receipt","raw")})
            z=extract(root,key,pins,modern)
            row=dict(stage=group,version="2.2"if modern else a["version"],initial=int(not a or a["first"]=="True"),**z)
            out.append(row)
    check(len(out)==164 and len(attempts)==165,"effectifs")
    fields=list(dict.fromkeys(k for row in out for k in row))
    with sortie.open("x",encoding="utf-8",newline="")as fh:
        writer=csv.DictWriter(fh,fields,lineterminator="\n")
        writer.writeheader()
        for row in out:
            writer.writerow({k:round(v,9)if isinstance(v,float)else v for k,v in row.items()})

if __name__=="__main__":
    main(*map(Path,sys.argv[1:]))

