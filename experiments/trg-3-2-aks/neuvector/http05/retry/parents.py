"""Permit H5R only after a sealed, pre-traffic technical failure. Offline."""
import argparse,json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import make as M
from make import H,sha,need

# The keys are planned slots. No Pod UID, private path or control key is exported.
# Add only a separately reviewed and archived incident before opening another pair.
INCIDENTS={
    "nv32h-01-1-h5":("np12","7688eed4709ab46985436d58e4401f95724b3f8a3ee6ce991cda11baca2610bb",
                     "6a5df7372eadf06dd4498021c5f98b3157b2c354092a631a6471c7a9e16de5ac")
}
POOLS={
    "np12":("bcb0120d0caa6941978f9b978b4a3b4893fafb9eaeb1da9a0242767d6a3ebc56",
            "d2a5be33311e0961a5dd7f34ff186cd2bb8876e27b7063f352ad37c9cc2927fd"),
    "np15":(M.PINS["pool/transport.sh"],"26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d")
}

def link(run):
    need(re.fullmatch(M.C.B.BASE+"-h5r",run),"run")
    pair=run[:-5]
    related=[k for k in INCIDENTS if k.startswith(pair)]
    need(related,"no_archived_parent")
    old=run[:-1]
    k=old if old in related else related[0]
    _,raw,journal=INCIDENTS[k]
    return dict(run=run,source_run=old,source_sha256=raw,source_seal_sha256=journal,
                retry_of=raw if old==k else None,
                reason="technical_before_window" if old==k else "paired_unstarted")

def preflight(folder,run,live):
    sys.path.insert(0,str(live))
    import retirement as T,pair as P
    need(Path(T.__file__).resolve().parent==live==Path(P.__file__).resolve().parent,"module")
    L=T.L
    dec=T.decode
    tag,pin,seal=INCIDENTS[run]
    def file(name):
        p=folder/name
        need(p.is_file() and not p.is_symlink() and p.absolute()==p.resolve(),"private_input")
        return p.read_bytes()
    data=dec(file("dual.json"))
    need(set(data)=={"run","left","right","sha256"} and data["run"]==run and data["sha256"]==pin,"parent_pin")
    ticket=T.prepare(data)
    raw=T.b64(data["left"])
    need(all(file("retrieved/"+k+".tar")==raw for k in ("account0","account1","capture")),"copies")
    files=L.archive(raw,pin,run)
    doc=dec(files["render.json"])
    need(doc==dec(file("case.json")) and doc["campaign"]=="nv32h-h5" and doc["phase"]=="comparison"
         and doc["leaf"].endswith("/trg/nv32-http@"+H.HTTP) and
         doc["controlImage"].endswith("/trg/nv32-control@"+H.CONTROL),"old_inputs")
    state=ticket["status"]
    need(state["stage"]=="exclusive" and state["exit"]==4 and state["scope"] is True,"preflight")
    need(not any(p.startswith(("bridge-","action-","task-","revoked.","trusted.","reader.log"))
                 for p in files),"already_engaged")
    start=dec(files["start.json"])
    op=dec(files["pool.json"])
    end=dec(files["pool-close.json"])
    need((op["sha256"],op["script_sha256"])==POOLS[tag] and sha(file("run.sh"))==op["script_sha256"]
         and op["run"]==end["run"]==run and op["wrong_method"]==op["wrong_path"]==403
         and op["start_us"]<op["ready_us"]<end["closed_us"] and end["exit"] in (0,143)
         and end["closed_us"]*1000<start-12*P.S,"pre_window")
    for role in ("client","target","witness","timer0","timer1"):
        rows=L.lines(files[role+".log"])
        need([r["event"] for r in rows[:2]]==["identity","schedule"] and
             rows[1]["start_ns"]==start and rows[0]["image"]==H.HTTP and
             all(x["run"]==run and x["role"]==("timer" if role.startswith("timer") else role) and x["utc_ns"]<start-12*P.S for x in rows),"traffic")
        for r in rows[2:]:
            need(r["event"]=="ready" or (role=="target" and
                 (r["event"]=="guard" or (r["event"]=="apply" and r["state"]=="TRUSTED"))),"preflight_only")
    choices=L.lines(files["probe-choice.jsonl"])
    need(choices and all(r["age_us"]>1100000 for r in choices),"different_cause")
    signed=L.lines(files["proof.log"])
    bank={x["digest"]:x for x in signed}
    scope=ticket["scope"]
    events=[dec(line) for line in files["control.log"].splitlines() if line.startswith(b"{")]
    anchors={}
    for entry in L.lines(files["anchors.events.jsonl"]):
        if entry["type"]=="BOOKMARK":continue
        obj=entry["object"]
        need(entry["type"] in ("ADDED","MODIFIED") and obj["metadata"]["name"]=="trg31-anchor"
             and obj["metadata"]["namespace"]==scope["Namespace"],"anchor")
        anchors[obj["data"]["record"]]=obj["metadata"]["resourceVersion"]
    need(0<len(events)==3*len(bank)==3*len(signed),"control_log")
    previous=None
    for i,(verified,evt,cas) in enumerate(zip(events[::3],events[1::3],events[2::3],strict=True),1):
        need((verified["event"],evt["event"],cas["event"])==
             ("trg32_verified","trg31_decision","trg32_journal_commit")
             and evt["generation"]==cas["generation"]==i and evt["state"]=="TRUSTED"
             and evt["utc_ns"]<=cas["post"][1]<start-12*P.S and cas["uid"]==scope["JournalUID"]
             and cas["scope_sha256"]==P.A.scope_hash(scope)
             and (previous is None or previous==cas["previous_rv"]) and cas["previous_rv"]!=cas["rv"],"journal_order")
        previous=cas["rv"]
        rec=T.verify_decision(cas["data"],scope,ticket["created"])
        raw=cas["data"]["record"]
        need(rec["Generation"]==i and rec["Digest"]==verified["digest"] and
             sha(raw.encode())==cas["record_sha256"],"grant")
        x=bank[rec["Digest"]]
        p=dict(cas["data"],journal_uid=cas["uid"],journal_rv=cas["rv"],anchor=raw,anchor_rv=anchors[raw],
               payload_b64=x["payload_b64"],source_signature=x["source_signature"])
        need(P.A.verify_record(scope,p,"restore",evt["utc_ns"],renewal=i>1)==rec,"source")
    b=file("journal.private.json")
    need(sha(b)==seal,"sealed_pin")
    env=dec(b)
    snap=dec(env["snapshot"])
    need(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
         "journal_namespace","scope","run","phase")),"seal_crosslink")
    j=snap["journal"]
    need(j["uid"]==scope["JournalUID"] and j["name"]==run and j["rv"] and j["namespace"]==scope["JournalNamespace"]
         and j["labels"]["trg32.io/link"]==run and env["archive_name"]==run+"-seal-"+j["uid"]
         and env["archive_uid"]!=j["uid"] and env["archive_rv"],"seal_identity")
    final=T.verify_decision(j["data"],scope,ticket["created"])
    need(final["Binding"]==rec["Binding"] and final["Generation"]>=rec["Generation"]
         and final["State"]=="TRUSTED" and P.A.nanos(final["Decided"])<start,"sealed_state")

def validate(original,captures,run,launch):
    live=H.lock(original)
    lineage=link(run)
    for j in (1,2):
        old=run[:-5]+str(j)+"-h5"
        want=None
        if old in INCIDENTS:
            want=captures/("comparison-"+old+"-"+INCIDENTS[old][0])
            preflight(want,old,live)
        for folder in captures.glob("comparison-"+old+"-np*"):
            need(folder.is_dir() and not folder.is_symlink(),"folder")
            if folder!=want:
                need({p.name for p in folder.iterdir()}<={"case.json","cleanup.sh","invoke.sh","run.sh",
                      "dry.private","leaf.json"},"other_traffic")
    if launch:
        need(not any(captures.glob("comparison-"+run+"-np*")),"duplicate_h5r")
    return lineage

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","captures"):cli.add_argument("--"+k,required=True,type=Path)
    cli.add_argument("--run",required=True)
    cli.add_argument("--launch",action="store_true")
    o=cli.parse_args()
    print(json.dumps(validate(o.original,o.captures,o.run,o.launch),sort_keys=True))
