"""Read the private, immutable HTTP arm fragments. Never applies or deletes objects."""
import argparse,base64,json,os,re,shutil,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import read_live as L
from plan import decode,pack,require as check,sha
UID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
ENV=dict(cluster="KUBE_SYSTEM_UID",namespace="NS_UID",journal_namespace="JOURNAL_NS_UID")
LIMIT=320000

def write(file,data):
    with file.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    check(file.read_bytes()==data,"local_write")

def envelope(raw,logs_only):
    if logs_only:
        text=raw.decode("utf-16" if raw.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig")
        rc=None
    else:
        env=decode(raw)
        check(env.get("provisioningState","Succeeded")=="Succeeded" and type(env["exitCode"]) is int,"command_failed")
        text,rc=env["logs"],env["exitCode"]
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    ends=[x for x in lines if x.startswith("final-rc-")]
    if logs_only or ends:
        check(len(ends)==1 and lines[-1]==ends[0] and re.fullmatch(r"final-rc-[0-9]{1,3}",ends[0]),"missing_final_rc")
        n=int(lines.pop()[9:])
        check(n<=255 and rc in (None,0,n),"rc_conflict")
        rc=n
    check(type(rc) is int and 0<=rc<=255,"rc")
    return lines,rc

def validate(parts,doc,scope):
    run=doc["run"]
    check(doc["phase"] in ("qualification","comparison") and doc["ns"]=="trg31-hc-a"
          and doc["sys"]=="trg31-hc-u" and doc["position"] in L.H.positions()
          and doc["position"]["id"]==run and re.fullmatch("[a-z0-9][a-z0-9-]{2,40}",doc["campaign"]),"case")
    check(set(scope)==set(ENV) and all(re.fullmatch(UID,v) for v in scope.values()) and len(set(scope.values()))==3,"scope")
    check(len(parts)<=32,"part_count")
    ids=set()
    key=None
    for i,p in enumerate(parts):
        check(set(p)=={"kind","name","namespace","uid","sha256","index","parts"} and p["kind"]=="trg32-private-tar"
              and p["namespace"]==doc["sys"] and re.fullmatch(UID,p["uid"]) and p["uid"] not in ids,"part_identity")
        check(type(p["parts"]) is int and p["parts"]==len(parts) and type(p["index"]) is int and p["index"]==i,"part_order")
        m=re.fullmatch(re.escape(run)+r"-("+UID+"|"+re.escape(doc["campaign"])+r")-archive-"+str(i),p["name"])
        check(m and (key is None or m[1]==key),"part_name")
        ids.add(p["uid"])
        key=m[1]
        check(re.fullmatch("[a-f0-9]{64}",p["sha256"]) and p["sha256"]==parts[0]["sha256"],"part_hash")
    return dict(run=run,scope=scope,parts=parts,key=key)

def parse(raw,logs_only,doc,scope):
    lines,rc=envelope(raw,logs_only)
    parts=[decode(line) for line in lines if "trg32-private-tar" in line]
    # The only direct (small) archives are single-line, unwrapped base64.
    direct=[x for x in lines if len(x)>=1024 and re.fullmatch(r"[a-zA-Z0-9+/]+={0,2}",x)]
    check((parts and not direct) or (not parts and len(direct)==1),"absent_or_ambiguous")
    req=validate(parts,doc,scope)
    if direct:
        check(len(direct[0])<=380000,"direct_size")
        return req,rc,base64.b64decode(direct[0],validate=True)
    return req,rc,None

def read_part(src,p):
    check(set(src)=={"part","rv","body"} and pack(src["part"])==pack(p) and
          isinstance(src["rv"],str) and 0<len(src["rv"])<=256,"part_substitution")
    data=src["body"]
    final=p["index"]+1==p["parts"]
    check(0<len(data)<=LIMIT and len(data)%4==0 and (final or len(data)==LIMIT and "=" not in data),"part_size")
    raw=base64.b64decode(data,validate=True)
    check(base64.b64encode(raw).decode()==data,"part_encoding")
    return raw

def proof(doc,req,rc,raw,rvs):
    parts=req["parts"]
    check(len(parts)==len(rvs) and all(isinstance(s,str) and s for s in rvs),"missing_part")
    h=sha(raw)
    if parts:check(parts[0]["sha256"]==h and len(parts)==(len(raw)*4//3+LIMIT-1)//LIMIT,"tar_digest")
    files=L.archive(raw,h,doc["run"])
    check(pack(decode(files["render.json"]))==pack(doc),"foreign_render")
    state=decode(files["status.json"])
    check(type(state["exit"]) is int and state["exit"]==rc,"exit_mismatch")
    check(state["scope"] is True and all(state[k]==v for k,v in req["scope"].items()),"foreign_cluster")
    j=[x["uid"] for x in L.lines(files["created.jsonl"]) if (x["ns"],x["kind"],x["name"])==(doc["sys"],"ConfigMap",doc["run"])] if files.get("created.jsonl") else []
    check(len(j)<=1 and (not j or re.fullmatch(UID,j[0])),"journal")
    if parts:check(req["key"]==(j[0] if j else doc["campaign"]),"foreign_journal")
    if "scope.json" in files:
        s=decode(files["scope.json"])
        check(j==[s["TRG32_JOURNAL_UID"]] and s["TRG32_JOURNAL_NAME"]==doc["run"] and
              s["TRG32_NAMESPACE_UID"]==state["namespace"] and s["TRG32_CLUSTER_UID"]==state["cluster"],"scope_file")
    return dict(request=req,resource_versions=rvs,sha256=h,manifest_sha256=sha(files["SHA256SUMS"]),
                case_sha256=sha(pack(doc)),size=len(raw),stage=state["stage"],capture_exit=rc)

def invoke(folder,i,rg,cluster,subscription):
    for v in (rg,cluster):
        check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,89}",v),"azure_name")
    az=shutil.which("az")
    check(az,"az_missing")
    args=[az,"aks","command","invoke","-g",rg,"-n",cluster,"--command","bash pull.sh "+str(i),
          "--file","pull.sh","--file","parts.json","--only-show-errors","--output","json"]
    if subscription:
        check(re.fullmatch(UID,subscription),"subscription")
        args.extend(["--subscription",subscription])
    r=subprocess.run(args,cwd=folder,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=240)
    check(r.returncode==0,"az_command_"+str(i))
    env=decode(r.stdout)
    if env.get("exitCode")!=0 or env.get("provisioningState","Succeeded")!="Succeeded":
        label=re.findall(r"^nv-fetch-([a-z_]+)$",env.get("logs","") or "",re.M)
        raise ValueError("remote_"+str(i)+"_"+(label[-1] if label else "failed"))
    return decode(env["logs"])

def get(o,call=invoke):
    doc=decode(o.case.read_bytes())
    scope={k:os.getenv(v,"") for k,v in ENV.items()}
    src=(o.logs or o.receipt).read_bytes()
    req,rc,raw=parse(src,bool(o.logs),doc,scope)
    out=o.out
    if not o.resume:out.mkdir(mode=0o700,exist_ok=False)
    check(out.is_dir() and not out.is_symlink(),"out")
    def store(name,data):
        dest=out/name
        if o.resume and dest.is_file():
            check(not dest.is_symlink() and dest.read_bytes()==data,"resume_conflict")
        else:write(dest,data)
    store("parts.json",pack(req)+b"\n")
    store("pull.sh",(HERE/"pull.sh").read_bytes().replace(b"\r\n",b"\n"))
    store("source.sha256",(sha(src)+"\n").encode())
    fragments=[]
    rvs=[]
    for p in req["parts"]:
        i=p["index"]
        file=out/("segment-%02d.json"%i)
        if o.resume and file.is_file():
            check(not file.is_symlink(),"symlink")
            item=decode(file.read_bytes())
        else:
            item=call(out,i,o.resource_group,o.cluster,o.subscription)
        fragments.append(read_part(item,p))
        store(file.name,pack(item)+b"\n")
        rvs.append(item["rv"])
    if fragments:raw=b"".join(fragments)
    store("capture.tar",raw)
    report=proof(doc,req,rc,raw,rvs)
    store("receipt.json",pack(report)+b"\n")
    return report

def dual(o):
    doc=decode(o.case.read_bytes())
    rec=decode(o.proof.read_bytes())
    check(not o.left.samefile(o.right),"same_local_copy")
    a,b=o.left.read_bytes(),o.right.read_bytes()
    check(a==b and sha(a)==rec["sha256"],"double_copy")
    q=rec["request"]
    req=validate(q["parts"],doc,q["scope"])
    check(pack(proof(doc,req,rec["capture_exit"],a,rec["resource_versions"]))==pack(rec),"receipt_mismatch")
    enc=lambda data:base64.b64encode(data).decode("ascii")
    write(o.out,pack(dict(run=doc["run"],sha256=rec["sha256"],left=enc(a),right=enc(b)))+b"\n")
    return rec

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("op",choices=("get","dual"))
    parser.add_argument("--case",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    src=parser.add_mutually_exclusive_group()
    for x in ("logs","receipt"):src.add_argument("--"+x,type=Path)
    for x in ("left","right","proof"):parser.add_argument("--"+x,type=Path)
    for x in ("cluster","resource-group","subscription"):parser.add_argument("--"+x)
    parser.add_argument("--resume",action="store_true")
    o=parser.parse_args()
    if o.op=="get":
        check((o.logs or o.receipt) and o.cluster and o.resource_group,"get_arguments")
        r=get(o)
    else:
        check(o.left and o.right and o.proof and not o.resume,"dual_arguments")
        r=dual(o)
    ok=r["capture_exit"]==0 and r["stage"]=="collected"
    print(json.dumps(dict(transport=o.op,sha256=r["sha256"],bytes=r["size"],parts=len(r["resource_versions"]),
               capture_exit=r["capture_exit"],complete=ok,scientific_replay=False)))
    return 0 if ok else 2

if __name__=="__main__":
    try:code=main()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-zA-Z0-9_]{1,60}",str(exc)) else type(exc).__name__
        print(json.dumps(dict(transport="failed",reason=reason)),file=sys.stderr)
        code=3
    raise SystemExit(code)
