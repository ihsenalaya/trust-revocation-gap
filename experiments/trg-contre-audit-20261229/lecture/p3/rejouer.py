"""Audit secondaire P3. Rejouer avec python3 -I -B rejouer.py LECTURE_3 DEST."""
import csv, hashlib, io, math, sys, zipfile
from pathlib import Path
from statistics import median

ARCHIVE="7564c994a3ee4de2c326f2547d165190946bad6fabf69578ad65ced79a168d1c"
WAVES="a92caa1b7a53ba0529ed80c5dfe1f6bdbe1826ec5f14a2c1a08937473a4825a7"
MEAS="bcf69555f917a5414e13ddcc833908f91e498e6e324fad4dd147d6d3af7171a0"

def check(ok,why):
    if not ok:
        raise ValueError(why)
def pinned(path,want):
    b=path.read_bytes()
    check(hashlib.sha256(b).hexdigest()==want,"empreinte")
    return b
def read(data):
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
def key(a):
    return tuple(int(a[k])for k in ("block","size","workers"))
def load(lecture):
    w=read(pinned(lecture/"evidence/waves.csv",WAVES))
    rows=read(pinned(Path(__file__).with_name("mesures.csv"),MEAS))
    with zipfile.ZipFile(io.BytesIO(pinned(lecture/"reference/controle-trg-kind-verification-22.zip",ARCHIVE)))as f:
        invalid=[a for a in read(f.read("historique/p3-attempts.csv"))if a["status"]=="invalid"]
        ctl=read(f.read("export/p3/supplementary_waves.csv"))
    index={key(a):a for a in w}
    supp={key(a):a for a in ctl}
    check(len(index)==len(w)==160 and len(invalid)==5 and len(supp)==4,"registre")
    out=[]; controls=[]
    for row in rows:
        a={k:(v if k in ("stage","version","legacy_transport_sha256")else float(v))
           for k,v in row.items()if v}
        a.update(zip(("block","size","workers"),key(a)))
        for k in ("initial","c5","c10","c20","c30","c60"):
            a[k]=int(a[k])
        a["strict"]=int(a["mono_tail"]>=3)
        check(a["first_s"]<=a["last_s"] and a["c60"]==a["size"] and not a["unordered"],"séquence")
        if a["stage"]=="control":
            b=supp.pop(key(a))
            check(int(b["effective"])==a["size"] and b["three_streams_3s"]=="True" and a["strict"]
                  and abs(float(b["convergence_observed_s"])-a["last_s"])<1e-6,"contrôle")
            controls.append(a)
            continue
        b=index.pop(key(a))
        check(a["version"]==b["version"] and (b["first"]=="True")==a["initial"] and
              (b["follow_all_3s"]=="True")==a["strict"],"version ou suivi")
        for i,j in (("last_s","convergence_s"),("window","metrics_window_s"),("cpu","controller_cpu_s"),
                    ("rss","controller_rss_MiB"),("depth","queue_depth_peak"),("errors","reconcile_errors"),
                    ("requeues","queue_retries")):
            check(abs(float(b[j])-a[i])<1e-6,"écart "+i)
        for t in (5,10,20,30,60):
            check(a["c"+str(t)]==int(b["c"+str(t)]),"horizon")
        for k in ("queue","work"):
            check(abs(float(b[k+"_mean_s"])-a[k]/a[k+"_n"])<1e-6,"moyenne")
        a["manager"]=float(b["manager_cpu_s"])if b["manager_cpu_s"]else None
        a["manager_rss"]=float(b["manager_rss_high_MiB"])if b["manager_rss_high_MiB"]else None
        check(a["early10"]==int(b["e10"]),"premier passage")
        out.append(a)
    check(not index and not supp and sum(a["initial"]for a in out)==156,"couverture")
    return out,controls,invalid

def describe(x):
    def total(k):return sum(i[k]for i in x)
    def med(k):return median(i[k]for i in x)
    def pct(a,b):return 100*a/b if b else None
    wall=total("window")
    n=total("size")
    z=dict(waves=len(x),digests=n,follow3=sum(i["strict"]for i in x),first_med=med("first_s"),
           last_med=med("last_s"),tail_min=min(i["mono_tail"]for i in x),tail_max=max(i["mono_tail"]for i in x),
           spread_med=med("spread"),cpu_med=med("cpu"),rss_med=med("rss"),rss_max=max(i["rss"]for i in x),
           cpu_cores=total("cpu")/wall,cpu_per_digest=total("cpu")/n,
           queue_mean=total("queue")/total("queue_n"),work_mean=total("work")/total("work_n"),
           queue_pct=pct(total("queue"),total("queue")+total("work")),
           capacity_pct=pct(total("work"),sum(i["workers"]*i["window"]for i in x)),
           api_wall_pct=pct(total("api_busy"),wall),late=n-total("c10"))
    for k in ("c5 c10 c20 c30 c60 revised revised_after10 reappeared late_reappeared replaced window cpu queue queue_n work work_n "
              "recon recon_n source verify status errors requeues api_n api api_busy puts_n puts conflicts "
              "http409 code429 eviction404 patches evictions api_fail missing throttle_samples").split():
        z[k]=total(k)
    for k in ("source","verify","status"):
        z[k+"_pct"]=pct(total(k),z["recon"])
    z["other_pct"]=100-sum(z[k+"_pct"]for k in ("source","verify","status"))
    z["read_pct"]=pct(total("sum_first_read_s"),total("sum_verified_s"))
    z["read_scale_pct"]=pct(total("sum_scale_seen_s")-total("sum_first_read_s"),total("sum_verified_s"))
    z["after_scale_pct"]=100-z["read_pct"]-z["read_scale_pct"]
    if "early10" in x[0]:
        z["early10"]=total("early10")
    if all(i.get("manager")is not None for i in x):
        z["manager_cpu_med"]=med("manager")
        z["manager_rss_med"]=med("manager_rss")
    if all(i["version"]=="2.2" for i in x):
        for k in ("status409 status409_n matched status_unpaired pre wire post busy_status pre_busy "
                  "wire_busy cancel_lines cancel_inside cancel_border linked read_link patch_link total_link").split():
            z[k]=total(k)
        elapsed=z["pre"]+z["wire"]+z["post"]
        for k in ("pre","wire","post"):z[k+"_pct"]=pct(z[k],elapsed)
        z["status_overlap"]=total("pre_wire_overlap")
        z["pre_wall_pct"]=pct(z["pre_busy"],wall)
        z["status_wall_pct"]=pct(z["busy_status"],wall)
        z["delay_patch_pct"]=pct(z["patch_link"]-z["read_link"],z["total_link"])
    return z

def contrast(x,n):
    d={key(a):a for a in x if a["size"]==n}
    z=[]
    for b in range(1,11):
        u=d.get((b,n,1)); v=d.get((b,n,8))
        if not (u and v and u["version"]==v["version"]):continue
        row=dict(block=b,size=n,version=u["version"])
        for k in ("first_s","first_all_s","first_retained_s","last_s","revised","revised_after10","cpu","rss","spread","reappeared","replaced","mono_tail","status","api","work","source","queue","conflicts"):
            row[k]=v[k]-u[k]
        for k in ("c5","c10","c20","c30","c60","early10"):
            row[k+"_pp"]=100*(v[k]-u[k])/n
        for k in ("sum_first_read_s","sum_scale_seen_s","sum_verified_s"):
            row[k]=(v[k]-u[k])/n
        for k in ("queue","work"):
            row[k+"_mean"]=v[k]/v[k+"_n"]-u[k]/u[k+"_n"]
        row["cpu_pct"]=100*(v["cpu"]/u["cpu"]-1)
        row["cpu_digest"]=(v["cpu"]-u["cpu"])/n
        row["controller_cores"]=v["cpu"]/v["window"]-u["cpu"]/u["window"]
        if u["manager"] is not None and v["manager"] is not None:
            row["manager_cpu"]=v["manager"]-u["manager"]
            row["manager_rss"]=v["manager_rss"]-u["manager_rss"]
        z.append(row)
    return z

def interval(values):
    # IC bilatéral du signe sans interpolation. Aucun IC fini si n<6.
    y=sorted(values)
    n=len(y)
    allowed=[(i,1-2*sum(math.comb(n,r)for r in range(i+1))/2**n)
             for i in range(n//2)]
    ci=[(i,c)for i,c in allowed if c>=.95]
    pos=sum(v>0 for v in y)
    neg=sum(v<0 for v in y)
    out=dict(n=n,median=median(y),min=y[0],max=y[-1],negative=neg,positive=pos,equal=n-neg-pos)
    if ci:
        i,c=ci[-1]
        out.update(low=y[i],high=y[-1-i],coverage=c)
    return out

def write(dest,name,data):
    fields=list(dict.fromkeys(k for row in data for k in row))
    with (dest/(name+".csv")).open("x",encoding="utf-8",newline="")as f:
        w=csv.DictWriter(f,fields,lineterminator="\n")
        w.writeheader()
        for row in data:
            w.writerow({k:round(v,9)if isinstance(v,float)else v for k,v in row.items()})

def run(lecture,dest):
    rows,ctl,invalid=load(lecture)
    valid=[a for a in rows if a["initial"]]
    cells=[]; pairs=[]; effects=[]
    for group,sub in (("initial",valid),("strict",[a for a in valid if a["strict"]]),
                      ("slots",rows),("1.0",[a for a in valid if a["version"]=="1.0"]),
                      ("1.1",[a for a in valid if a["version"]=="1.1"]),
                      ("2.2",[a for a in valid if a["version"]=="2.2"]),("controls",ctl)):
        cells.append(dict(view=group,size="all",workers="all",**describe(sub)))
        for size in (10,20,40,80):
            wave=[a for a in sub if a["size"]==size]
            if wave:
                cells.append(dict(view=group,size=size,workers="all",**describe(wave)))
            for w in (1,2,4,8):
                xs=[a for a in wave if a["workers"]==w]
                if xs:cells.append(dict(view=group,size=size,workers=w,**describe(xs)))
        if group=="controls":continue
        a=contrast(sub,10)
        b=contrast(sub,80)
        inter=[]
        for i in a:
            for j in b:
                if i["block"]==j["block"]and i["version"]==j["version"]:
                    diff={k:j[k]-i[k]for k in i if k not in ("version","size","block")and k in j}
                    inter.append(dict(version=i["version"],size="80-10",block=i["block"],**diff))
        for size,delta in ((10,a),(80,b),("80-10",inter)):
            if not delta:continue
            pairs.extend(dict(view=group,**q)for q in delta)
            for k in delta[0]:
                if k not in ("version","block","size")and all(k in q for q in delta):
                    effects.append(dict(view=group,size=size,metric=k,**interval([q[k]for q in delta])))
    # Invalides préservées, jamais promues. Bornes extrêmes à 10 s.
    bounds=[]
    for w in (1,2,4,8):
        ok=[a for a in valid if a["size"]==80 and a["workers"]==w]
        bad=[a for a in invalid if a["first"]=="True" and int(a["workers"])==w]
        check(len(ok)+len(bad)==10 and all(a["covered_10"]=="80"for a in bad),"sélection")
        c=sum(a["c10"]for a in ok)
        bounds.append(dict(workers=w,valid=len(ok),invalid=len(bad),confirmed=c,total=800,
                           worst=c/8,best=(c+80*len(bad))/8,
                           diagnostic=(c+sum(int(a["confirmed_10"])for a in bad))/8))
    dest.mkdir()
    for name,data in (("cellules",cells),("blocs",pairs),("contrastes",effects),("censure",bounds)):
        write(dest,name,data)

if __name__=="__main__":
    run(*map(Path,sys.argv[1:]))

