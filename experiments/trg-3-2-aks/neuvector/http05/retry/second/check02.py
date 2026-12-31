"""Verify H5 02-1 and H5R 02-2 in their own trusted readers. No common image claim."""
from pathlib import Path
import argparse,sys,types,re,json,subprocess
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import launch02 as M
import check as V
from launch02 import A,need,sha
H=A.H
NAMES=("h5x-02.csv","h5x-02-delays.csv","h5x-02.sha256")
ORIGINAL=types.SimpleNamespace(TOOLS=H.TOOLS,HTTP=H.HTTP,CONTROL=H.CONTROL,
    POOL="9e9daffbe1a25b1a7f9041f70a4ef859f93c1f2d15b67802bb460ab52eb2933f",
    SCRIPT="26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d")
NEXT=types.SimpleNamespace(**dict(vars(V.pins),SCRIPT=M.SCRIPT))
def plan(first):
    raw=A.M.C.PLAN
    if first:raw=raw.replace(b"-h5r",b"-h5")
    need(sha(raw)==(H.PLAN if first else "1abd1b3b4c901b02b93043beb70ea672f2e05d3bc55210f131a4c458032a345c"),"plan")
    return json.loads(raw)

def constants(run):
    first=run==A.FIRST
    k=ORIGINAL if first else NEXT
    return dict(phase="h5x",counted=False,counted_in_edition=False,**A.link(run),
        tools_sha256=k.TOOLS,pool_sha256=k.POOL,script_sha256=k.SCRIPT,
        control_digest=k.CONTROL,http_digest=k.HTTP)

def details(P,X,data,item,aks,run):
    first=run==A.FIRST
    pos=plan(first)["positions"][2 if first else 3]
    row=item["row"]
    root=item["root"]
    k=ORIGINAL if first else NEXT
    need(item["phase"]=="comparison" and all(row[m]==v for m,v in pos.items())
         and data["run"]==run==pos["id"] and root["campaign"]==("nv32h-h5" if first else "nv32h-h5r")
         and P.H.plan()==plan(first) and P.EPS==5_000_000,"run_identity")
    c=dict(root["conditions"])
    need(root["conditions_sha256"]==sha(P.pack(c)) and c["profile"]==plan(first)["profile"]
         and c.pop("probe_sha256")==k.HTTP.split(":")[1] and c.pop("control_sha256")==k.CONTROL.split(":")[1]
         and c["image"]==root["image"] and c["image"].endswith("/trg/nv32-http@"+k.HTTP),"images")
    # Keep registry, repository, cluster, node, boot, CNI and actuators equal.
    c["image"]=c["image"].split("@")[0]
    environment=[root[m] for m in ("cluster_uid","namespace_uid","backend","engines")]+[c]
    identity=item["identities"]|{root["source_key"],root["decision_key"]}
    record=dict(**constants(run),plan_sha256=sha(P.pack(P.H.plan())),**X.project(data,row))
    return dict(row=record,delays=H.D.phases(P,data,aks,item),env=sha(P.pack(environment)),
        ids=sorted(sha(x.encode()) for x in identity),start=item["start"],end=item["end"])

def first(o):
    P,X,(one,data),pool=A.parent(o.original,o.captures,o.aks)
    need((pool.SCRIPT,pool.POOL)==(ORIGINAL.SCRIPT,ORIGINAL.POOL),"first_source")
    result=details(P,X,data,one,o.aks,A.FIRST)
    d=o.captures/("comparison-"+A.FAILED+"-np15")
    failed=P.decode((d/"dual.json").read_bytes())
    files=P.L.archive(P.base64.b64decode(failed["left"]),failed["sha256"],failed["run"])
    _,cfg=P.L.clock_config(files)
    result["failed_keys"]=[sha(cfg[key].encode()) for key in ("SourceKeyB64","PublicKeyB64")]
    result["failed_end"]=P.decode(files["start.json"])+80_000_000_000
    return result

def reviewer():
    V.L=M.runner()
    V.A=A
    V.pins=NEXT
    return V.reviewer()

def second(o):
    T=reviewer()
    P,X=T.load(o.tools)
    folder=o.captures/("comparison-"+A.RETRY+"-np15")
    need(set(o.captures.glob("comparison-"+A.RETRY+"-np*"))=={folder},"duplicate")
    for p in (folder/"dual.json",folder/"run.sh",folder/"case.json"):
        need(p.is_file() and p.absolute()==p.resolve(),"attempt_path")
    data=P.decode((folder/"dual.json").read_bytes())
    need(set(data)=={"run","left","right","sha256"} and data["run"]==A.RETRY
         and sha((folder/"run.sh").read_bytes())==NEXT.SCRIPT,"capture")
    files=P.L.archive(P.base64.b64decode(data["left"],validate=True),data["sha256"],A.RETRY)
    need(P.decode((folder/"case.json").read_bytes())==P.decode(files["render.json"]),"case")
    result=details(P,X,data,P.read(data,o.aks),o.aks,A.RETRY)
    T.H.lock(o.tools)
    return result

def table(items):
    return {NAMES[0]:H.csv_bytes([k["row"] for k in items]),
            NAMES[1]:H.csv_bytes([r for k in items for r in k["delays"]],H.D.FIELDS)}

def audit(data,runs=(A.FIRST,A.RETRY)):
    B=H.parent().reader("bilan","h5x")
    fields=set(constants(A.FIRST))|B.TEXT|B.BOOL|B.SHA|B.NUM
    rows=H.parsed(data[NAMES[0]],fields)
    timing=H.parsed(data[NAMES[1]],set(H.D.FIELDS))
    need(len(rows)==len(runs) and len(timing)==2*len(runs),"pair_size")
    seen=set()
    for i,(r,run) in enumerate(zip(rows,runs,strict=True)):
        first=run==A.FIRST
        need(all(r[k]==("" if v is None else str(v)) for k,v in constants(run).items()),"origin")
        if first:need(r["raw_sha256"]==A.PINS[A.FIRST][0],"parent_hash")
        for key in ("raw_sha256","projection_sha256"):
            need(r[key] not in seen and r[key]!=A.PINS[A.FAILED][0],"duplicate_hash")
            seen.add(r[key])
        p=plan(first)
        item=B.validate(r,p["positions"][2 if first else 3],sha(B.pack(p)))
        phases=[H.D.validate(timing[2*i+j],item,op) for j,op in enumerate(("withdraw","restore"))]
        need(phases[0]["generation"]<phases[1]["generation"],"generation")
    return data

def paired(o):
    # Separate interpreters. Both locked editions use the same Python module names.
    args=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"--read-parent",
         "--captures",str(o.captures),"--original",str(o.original),"--aks",str(o.aks)]
    proc=subprocess.run(args,capture_output=True)
    need(proc.returncode==0,"original_arm")
    a=json.loads(proc.stdout)
    b=second(o)
    need(a["env"]==b["env"],"different_environment")
    need(max(a["end"],a["failed_end"])+5_000_000<b["start"] and
         not set(a["ids"]+a["failed_keys"]).intersection(b["ids"]),"overlap")
    return audit(table([a,b]))

def save(data,out,write):
    content=dict(data)
    content[NAMES[-1]]="".join(sha(content[k])+"  "+k+"\n" for k in NAMES[:-1]).encode()
    if write:out.mkdir(exist_ok=True,parents=True)
    need(out.is_dir() and out.absolute()==out.resolve(),"folder")
    if write:need(not any((out/k).exists() for k in content),"already_exists")
    for k,b in content.items():
        p=out/k
        if write:
            with p.open("xb") as f:f.write(b)
        need(p.is_file() and not p.is_symlink() and p.read_bytes()==b,"receipt")

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","tools","aks","captures","out"):parser.add_argument("--"+k,type=Path)
    opt=parser.add_mutually_exclusive_group(required=True)
    for k in ("validate","write","check","read-parent"):opt.add_argument("--"+k,action="store_true",help=argparse.SUPPRESS if k=="read-parent" else None)
    parser.add_argument("--public",action="store_true")
    o=parser.parse_args()
    if o.public:
        need(o.check and o.out and not any((o.original,o.tools,o.aks,o.captures)),"public_check")
        data=audit({k:(o.out/k).read_bytes() for k in NAMES[:2]})
    else:
        need(o.original and o.aks and o.captures,"original")
        if o.read_parent:
            a=first(o)
            audit(table([a]),(A.FIRST,))
            print(json.dumps(a,separators=(",",":")))
            return
        need(o.tools,"tools")
        data=paired(o)
    if not o.validate:
        need(o.out,"output")
        save(data,o.out,o.write)
    print(json.dumps(dict(verified=True,private_replay=not o.public,series="h5x",pair=2,homogeneous=False,counted=False)))

if __name__=="__main__":
    try:main()
    except Exception as e:
        msg=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-z_]{2,36}",str(e)) else type(e).__name__
        print("Rejeu refusé. "+msg,file=sys.stderr)
        raise SystemExit(3)
