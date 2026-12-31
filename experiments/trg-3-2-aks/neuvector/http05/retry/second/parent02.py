"""Verify H5 02-1 once and keep H5 02-2 in full as an invalid clock run."""
from pathlib import Path
import sys,json,re,argparse
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import make as M
from make import H,E,need,sha
FIRST="nv32h-02-1-h5"
FAILED="nv32h-02-2-h5"
RETRY=FAILED+"r"
PINS={
 FIRST:("cc1ae179e3090503583495735c8ca3bc3b3cc2232ced956774f5082618796448","6d54df351a7791125053a1fda0b87e1dacb4757e406aebd495e139e031925829"),
 FAILED:("93ffbd42b84d2423b6115fcbe8144e3101c6b6571245e187fb188377e647ce0c","2979dda85186cf88266a5c646eac2b0a8f08ecc9c540b3bf8e29c9783289f161")}
def link(run):
    need(run in (FIRST,RETRY),"unauthorized_slot")
    source=FIRST if run==FIRST else FAILED
    archive,journal=PINS[source]
    return dict(run=run,source_run=source,source_sha256=archive,source_seal_sha256=journal,
         reason="kept_valid" if run==FIRST else "invalid_clock_offset",retry_of=None if run==FIRST else archive)

def parent(original,captures,aks):
    H.lock(original)
    sys.path.insert(0,str(HERE.parents[1]/"pool"))
    pool=E.module(M.base("pool/review.py"),HERE.parents[1]/"pool/review.py")
    pool.T.H=pool.edition()
    P,X=pool.load(original)
    import retirement as T
    need(Path(T.__file__).resolve().parent==H.lock(original),"shadow")
    checked=[]
    for run in (FIRST,FAILED):
        folder=captures/("comparison-"+run+"-np15")
        need(not folder.is_symlink() and folder.absolute()==folder.resolve(),"private_origin")
        def file(k):
            p=folder/k
            need(p.is_file() and p.absolute()==p.resolve(),"private_file")
            return p.read_bytes()
        for other in captures.glob("comparison-"+run+"-np*"):
            if other!=folder:
                need(not other.is_symlink() and {p.name for p in other.iterdir()}<={"case.json","cleanup.sh","invoke.sh","run.sh","dry.private","leaf.json"},"other_traffic")
        data=P.decode(file("dual.json"))
        need(set(data)=={"run","left","right","sha256"} and data["run"]==run and data["sha256"]==PINS[run][0],"parent")
        ticket=T.prepare(data)
        tar=T.b64(data["left"])
        need(all(file("retrieved/"+k+".tar")==tar for k in ("account0","account1","capture")),"copies")
        files=P.L.archive(tar,data["sha256"],run)
        case=P.decode(file("case.json"))
        need(case==P.decode(files["render.json"]) and case["campaign"]=="nv32h-h5" and
             ticket["status"]["stage"]=="collected" and ticket["status"]["exit"]==0 and
             sha(file("run.sh"))==pool.SCRIPT,"source_edition")
        seal=file("journal.private.json")
        need(sha(seal)==PINS[run][1],"seal")
        env=P.decode(seal)
        snap=P.decode(env["snapshot"])
        need(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
             "journal_namespace","scope","run","phase")),"seal_crosslink")
        j=snap["journal"]
        need(j["uid"]==ticket["scope"]["JournalUID"] and j["name"]==run and j["rv"] and j["namespace"]=="trg31-hc-u"
             and j["labels"]["trg32.io/link"]==run and env["archive_name"]==run+"-seal-"+j["uid"]
             and env["archive_uid"]!=j["uid"] and env["archive_rv"],"seal_identity")
        end=T.verify_decision(j["data"],ticket["scope"],ticket["created"])
        if run==FIRST:
            one=P.read(data,aks)
            need(one["row"]["arm"]=="NeuVector" and one["phase"]=="comparison" and one["row"]["order"]==1,"first")
            checked.append((one,data))
            continue
        need(case["position"]["arm"]=="TRG32" and case["position"]["order"]==2,"failed_position")
        try:P.read(data,aks)
        except ValueError as e:need(str(e)=="offset","different_failure")
        else:raise ValueError("valid_slot")
        pool.transport(files,case["position"],P.decode)
        start=P.decode(files["start.json"])
        need(start>one["end"]+P.EPS,"overlap")
        doc,cfg=P.L.clock_config(files)
        raw,proofs=P.L.controllers(files,cfg)
        root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=cfg["Image"],
             source_key=cfg["SourceKeyB64"],decision_key=cfg["PublicKeyB64"],backend=cfg["Backend"])
        P.R.decisions(raw,proofs,dict(config=cfg),root,doc["position"],start)
        need(end["Generation"]>=len(proofs) and root["source_key"]!=one["root"]["source_key"]
             and root["decision_key"]!=one["root"]["decision_key"]
             and all(root[k]==one["root"][k] for k in ("cluster_uid","namespace_uid","image")),"attempt_origin")
        seq=[x for x in P.L.frames(files,"timer0",run) if x["event"]=="exchange"]
        need(len(seq)==24 and P.EPS==5000000 and any(x["remote"]["utc"]-x["before"]["utc"]>P.EPS or
             x["remote"]["utc"]-x["after"]["utc"]< -P.EPS for x in seq),"no_offset_failure")
    return P,X,checked[0],pool

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","captures","aks"):cli.add_argument("--"+k,required=True,type=Path)
    opt=cli.parse_args()
    parent(**vars(opt))
    print(json.dumps(link(RETRY),sort_keys=True))
