"""Private, read-only H5 qualification of an additional matched-image pair."""
import argparse,sys,json,types,re,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import sources as S
from sources import BASE,HERE,need,sha

TWO=[
 ('nv32h-02-1-h5','verified','cc1ae179e3090503583495735c8ca3bc3b3cc2232ced956774f5082618796448','6d54df351a7791125053a1fda0b87e1dacb4757e406aebd495e139e031925829'),
 ('nv32h-02-2-h5','invalid_offset','93ffbd42b84d2423b6115fcbe8144e3101c6b6571245e187fb188377e647ce0c','2979dda85186cf88266a5c646eac2b0a8f08ecc9c540b3bf8e29c9783289f161'),
 ('nv32h-02-2-h5r','verified','a5444411e13e541f77abef56312869bab73cd93ce0a62c4598791e49f4e556cb','3ed19ffe0cc348fb8ffe8d9ce99aea360c3ae51c9f6ffd54827a23db78e45736')]
# One failed pre-opening reader on 08-2. Bind both parent captures and their seals.
EIGHT=[
 ('nv32h-08-1-h5','verified','9ec0344d0a56c5849a5f046e3140752c104dfe87f2ccfe88a98d73ee4a3943f8','a1c2e049efa46f049d4898afe47ee9a2613a08a98a76072831605bf006b53ef8'),
 ('nv32h-08-2-h5','reader_preflight','0fed429c1d95e307a181c0c5b63c29dfea5c17d10b7a66971a754c65498d1eae','8c147ebdce3dca1c3437d77f7d521a3818de366958acb960921d411d3cd17430')]

def preflight(P,files,end):
    code=P.decode(files['render.json'])['reader']['spec']['containers'][0]['command'][-1]
    need(code.splitlines()[50].strip()=='check(x["journal"]["value"]["record"]==x["anchor"]["value"]["record"] or pre==0)'
         and sha(files["reader.log"])=="d9c108e4efd3435d8b5bc5e8aacb06ffde307cd9b45de4f4ccc7efb15ac007d1"
         and not files['nv-watch.jsonl'] and 'reader-ready.json' not in files
         and [r["event"] for r in P.L.lines(files['client.log'])]==['identity','schedule']
         and end['State']=='TRUSTED', 'not_preflight')

def runs(n):
    need(type(n) is int and 2<=n<=8,"pair")
    return [f"nv32h-{n:02d}-{i}-h5m" for i in (1,2)]

def certify(n,records):
    r=runs(n)
    olds=[s[:-1] for s in r]
    if n==2:need([tuple(x) for x in records]==TWO,"mixed_parent")
    elif n==8 and [tuple(x) for x in records]==EIGHT:pass
    else:
        sequence=[(x[0],x[1]) for x in records]
        need(sequence in ([(olds[0],"invalid_offset")],
             [(olds[0],"verified"),(olds[1],"invalid_offset")]),"no_clock_incident")
    seen=set()
    for run,state,archive,seal in records:
        for h in (archive,seal):
            need(re.fullmatch("[0-9a-f]{64}",h) and h not in seen,"receipt_hash")
            seen.add(h)
    return dict(pair=n,schema="h5m-comparability-v1",parents=[list(x) for x in records])

class Lineage:
    def __init__(self,certificate):
        self.n=certificate["pair"]
        self.runs=runs(self.n)
        self.cert=certify(self.n,certificate["parents"])
        need(certificate==self.cert,"lineage")
    def link(self,run):
        need(run in self.runs,"invalid_slot")
        j=self.runs.index(run)
        rows=self.cert["parents"]
        base=rows[-1] if j else rows[0]
        source,state,digest,seal=base
        retry=(state in ("invalid_offset","reader_preflight") and source==run[:-1])
        why="matched_new_series" if state=="verified" else ("preflight_join" if state=="reader_preflight" else "clock_offset" if retry else "first_in_series")
        return dict(run=run,source_run=source,source_sha256=digest,source_seal_sha256=seal,
                    retry_of=digest if retry else None,reason=why,eligibility_sha256=sha(S.E.pack(self.cert)))

def raw(p):
    need(p.is_file() and p.absolute()==p.resolve(),"private_origin")
    return p.read_bytes()

def sealed(P,folder,run,script,tools):
    import retirement as T
    need(Path(T.__file__).resolve().parent==tools,"shadow")
    get=lambda k:raw(folder/k)
    archive=P.decode(get("dual.json"))
    need(set(archive)=={"run","left","right","sha256"} and archive["run"]==run,"attempt")
    ticket=T.prepare(archive)
    b=T.b64(archive["left"])
    need(all(get("retrieved/"+k+".tar")==b for k in ("account0","account1","capture")),"copies")
    files=P.L.archive(b,archive["sha256"],run)
    doc=P.decode(get("case.json"))
    need(doc==P.decode(files["render.json"]) and doc["campaign"]=="nv32h-"+run.split("-")[-1]
         and sha(get("run.sh"))==script,"edition")
    if run==EIGHT[1][0] and archive["sha256"]==EIGHT[1][2]:
        need(ticket['status']['stage']=='sensors' and ticket['status']['exit']==1,'unopened')
    else:
        need(ticket['status']['stage']=='collected' and ticket['status']['exit']==0,'incomplete')
    seal=get("journal.private.json")
    env=P.decode(seal)
    snap=P.decode(env["snapshot"])
    need(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
         "journal_namespace","scope","run","phase")),"seal_crosslink")
    j=snap["journal"]
    need(j["uid"]==ticket["scope"]["JournalUID"] and j["name"]==run and j["rv"] and j["namespace"]=="trg31-hc-u"
         and j["labels"]["trg32.io/link"]==run and env["archive_name"]==run+"-seal-"+j["uid"]
         and env["archive_uid"]!=j["uid"] and env["archive_rv"],"seal_identity")
    end=T.verify_decision(j["data"],ticket["scope"],ticket["created"])
    return archive,sha(seal),files,end

def old_files(root,prefix):
    allowed={"case.json","cleanup.sh","invoke.sh","run.sh","dry.private","leaf.json"}
    for d in root.glob("comparison-"+prefix+"-np*"):
        need(d.is_dir() and d.absolute()==d.resolve(),"attempt_path")
        if not {p.name for p in d.iterdir()}<=allowed:yield d

def mixed(o):
    second=BASE/"second"
    for k,h in (("parent02.py","734444d26f208926f086cbda108cdb00689ee94d161de8232bdd77a33636d3af"),
                ("launch02.py","4b920220c5faf6cf6ddca59a11a6d6737b8ca2b84054f4b2dfa75d5788832ad9"),
                ("check02.py","c0a471a1952c2f5e0be37b692f1386650e3439163dd2a8f4eeec2f289fa825f2")):
        need(sha(raw(second/k).replace(b"\r\n",b"\n"))==h,"reader")
    sys.path.insert(0,str(second))
    import check02 as U
    need(not list(old_files(o.captures,"nv32h-02-1-h5r")),"foreign_attempt")
    U.paired(types.SimpleNamespace(original=o.original,captures=o.captures,aks=o.aks,tools=o.retry_tools))
    import pair as P
    run=U.A.RETRY
    doc,seal,_,_=sealed(P,o.captures/("comparison-"+run+"-np15"),run,U.M.SCRIPT,U.M.L.scope().lock(o.retry_tools))
    need((doc["sha256"],seal)==TWO[2][2:] and U.ORIGINAL.HTTP!=U.NEXT.HTTP and
         U.ORIGINAL.CONTROL!=U.NEXT.CONTROL,"different_images")
    return certify(2,TWO)

def offset(P,pool,archive,files,end,run,o):
    doc,cfg=P.L.clock_config(files)
    pool.transport(files,doc["position"],P.decode)
    start=P.decode(files["start.json"])
    controller,proofs=P.L.controllers(files,cfg)
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
              source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
    P.R.decisions(controller,proofs,dict(config=cfg),root,doc["position"],start)
    seq=[x for x in P.L.frames(files,"timer0",run) if x["event"]=="exchange"]
    need(end["Generation"]>=len(proofs)>0 and len(seq)==24 and P.EPS==5000000 and any(
        x["remote"]["utc"]-x["before"]["utc"]>P.EPS or x["remote"]["utc"]-x["after"]["utc"]< -P.EPS
        for x in seq),"no_offset_failure")

def clock(o):
    tools=S.M.H.lock(o.original)
    sys.path.insert(0,str(BASE.parent/"pool"))
    pool=S.E.module(S.M.base("pool/review.py"),BASE.parent/"pool/review.py")
    pool.T.H=pool.edition()
    P,X=pool.load(o.original)
    records=[]
    for run in runs(o.pair):
        old=run[:-1]
        need(not list(old_files(o.captures,old+"r")),"foreign_attempt")
        existing=list(old_files(o.captures,old))
        if not existing:continue
        need(existing==[o.captures/("comparison-"+old+"-np15")],"other_attempt")
        doc,seal,files,end=sealed(P,existing[0],old,pool.SCRIPT,tools)
        if old==EIGHT[1][0] and doc["sha256"]==EIGHT[1][2]:
            preflight(P,files,end)
            records.append((old,'reader_preflight',doc["sha256"],seal))
            continue
        try:
            item=P.read(doc,o.aks)
            need(item["phase"]=="comparison" and item["row"]["id"]==old,"slot")
        except ValueError as exc:
            need(str(exc)=="offset","other_failure")
            offset(P,pool,doc,files,end,old,o)
            state="invalid_offset"
        else:state="verified"
        records.append((old,state,doc["sha256"],seal))
    return certify(o.pair,records)

def obtain(o):
    args=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"--pair",str(o.pair)]
    for k in ('original','captures','aks','retry_tools'):
        x=getattr(o,k,None)
        if x:args.extend(["--"+k.replace("_","-"),str(x)])
    result=subprocess.run(args,capture_output=True)
    need(result.returncode==0,"no_parent_evidence")
    return Lineage(json.loads(result.stdout))

def arguments(cli):
    for k in ("original","retry-tools","captures","aks"):cli.add_argument("--"+k,type=Path)

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument("--pair",type=int,required=True,choices=range(2,9))
    arguments(cli)
    o=cli.parse_args()
    need(o.original and o.captures and o.aks and (o.pair!=2 or o.retry_tools),"readers")
    print(json.dumps(mixed(o) if o.pair==2 else clock(o),sort_keys=True))
