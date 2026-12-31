"""Two-block predeclared comparison. Input only from the private dual readers."""
import argparse,csv,io,json,re,subprocess,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare

BASE={
    "h07":("15b83b790f4e87434b305ba7e682d18341bb806d48e7841963462d0d78142461",
           "bf371923bf14f0bd48ea7396f912697315253001a909d261d21240295d72d466"),
    "h09":("7dd539efbfb75fa797b8b94d37bb5c7e7b09b4d621fa36f80e07c8059e532045",
           "cf78b7194e1cead609585ea10c508ce06721177dc682e0a948d54834180a26b2"),
}
def need(test,why):
    if not test:raise ValueError(why)

def audited(version,paths,aks,digest):
    need(version in ("e","f") and len(paths)==2,"both blocks")
    tool=prepare if version=="f" else prepare.E
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dest=Path(tmp)/version
        tool.make(aks,dest,digest)
        p=subprocess.run([sys.executable,"-I","-B",str(dest/"compare.py"),"--aks-root",str(aks),
                          *(str(f) for f in paths)],capture_output=True,check=True)
    records=list(csv.DictReader(io.StringIO(p.stdout.decode("utf8"))))
    need([(r["block"],r["priority"]) for r in records]==[(k,s) for k in BASE for s in ("High","Medium","Low")],"matrix")
    docs=[json.loads(path.read_bytes()) for path in paths]
    need([d["block"] for d in docs]==list(BASE),"order")
    for d in docs:
        a,=d["arms"]
        need(d["operator_image"]==digest and d["contract"]=="adaptive32"+version+"-hg-v1" and
             d["pre_count"]==481 and d["copies"]==2 and d["seconds"]==72 and d["budget"]==120 and
             d["main_series"] is False and d["delay_ns"]==0 and 0<=d["clock_span_ns"]<=5000000 and
             a["operator_sha256"]==tool.binary and a["arm"]=="A88"+version.upper() and
             a["same_process"] and not a["process_start_changed"] and a["verified"] is True,"identity")
        if version=="e":
            need((d["result_sha256"],a["archive_sha256"])==BASE[d["block"]],"E lineage")
        else:
            need(a["startup_f"]["medium_release_ns"]==[0,1710000000,3420000000,5130000000]
                 and len(a["startup_f"]["medium_dispatch_ns"])==4,"stagger")
    return records,docs

def compare(left,right):
    before,e=left
    after,f=right
    need(len(before)==len(after)==6 and len(e)==len(f)==2,"shape")
    combined=e+f
    for field in ("opening_sha256","result_sha256"):
        values=[x[field] for x in combined]
        need(len(set(values))==4 and all(re.fullmatch("[a-f0-9]{64}",v) for v in values),"duplicated "+field)
    need(len(set(d["arms"][0]["archive_sha256"] for d in combined))==4,"reused evidence")
    for old,new in zip(before,after):
        need(all(old[k]==new[k] for k in old if k.startswith("hg_") or k in
            ("block","priority","stimulus","budget","tau_s")),"source mismatch")
        row={key:value for key,value in old.items() if key!="delta_get"}
        row.update({k:v for k,v in new.items() if k.startswith("f_")})
        for base in ("hg","e"):
            lo=float(row["f_rmst_lo_ns"])-float(row[base+"_rmst_hi_ns"])
            hi=float(row["f_rmst_hi_ns"])-float(row[base+"_rmst_lo_ns"])
            need(lo<=hi,"interval")
            tag="f_minus_"+base
            row[tag+"_rmst_lo_ns"]=lo
            row[tag+"_rmst_hi_ns"]=hi
            row[tag+"_direction"]="faster" if hi<0 else "slower" if lo>0 else "uncertain"
        idx=list(BASE).index(row["block"])
        for src,ver in ((e,"e"),(f,"f")):
            z=src[idx]["arms"][0]
            m=z["overhead"]
            c=z["classes"][row["priority"]]
            row[ver+"_by5"]=c["horizons"]["5"]["by"]
            row[ver+"_after5"]=c["horizons"]["5"]["later"]
            row[ver+"_unknown5"]=c["horizons"]["5"]["unknown"]
            for field in ("cpu_s","rss_end_bytes","kubernetes_total"):
                row[ver+"_"+field]=m[field] if row["priority"]=="High" else None
        row["f_last_initial_dispatch_ns"]=f[idx]["arms"][0]["startup_f"]["first_dispatch_latest_ns"] if row["priority"]=="High" else None
        yield row

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--digest",required=True)
    for v in ("e","f"):p.add_argument("--"+v,nargs=2,type=Path,required=True)
    a=p.parse_args()
    e=audited("e",a.e,a.aks_root,prepare.DIGEST_E)
    f=audited("f",a.f,a.aks_root,a.digest)
    rows=list(compare(e,f))
    w=csv.DictWriter(sys.stdout,fieldnames=rows[0],lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
