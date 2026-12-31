"""Separate name generation for 02..08. Preflight incidents only, never restart an observed arm."""
from pathlib import Path
import argparse
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import edition as E
from edition import P,L,T,decode,pack,sha,check

EXPERIMENT="nv32h-recovery-r2"
FST="nv32h-02-1"
ARCHIVE="f7566dbfea99bc47e31fa5645daeed86301564587575438911ac6042164b6f1a"
SEAL="a3af02794fd8f996c3132b3e1835c6eb27c1573d7f2c4fa8fe86f5b61b9a9cf5"

def preflight(folder):
    data=decode((folder/"dual.json").read_bytes())
    ticket=T.prepare(data)
    run=data["run"]
    check(re.fullmatch("nv32h-0[2-8]-[12]",run) and ticket["phase"]=="comparison" and
          ticket["status"]["stage"]=="exclusive" and ticket["status"]["exit"]==4,"preflight_only")
    f=L.archive(T.b64(data["left"]),data["sha256"],run)
    doc=decode(f["render.json"])
    check(doc==decode((folder/"case.json").read_bytes()) and doc["position"]["id"]==run and
          doc["leaf"].endswith("/trg/nv32-http@"+L.IMAGE) and
          doc["controlImage"].endswith("/trg/nv32-control@"+L.CONTROL),"old_inputs")
    check(not any(p.startswith(("bridge-","action-","task-","generation-","revoked.","trusted."))
                  for p in f),"already_applied")
    start=decode(f["start.json"])
    for role in ("client","target","witness","timer0","timer1"):
        rows=L.lines(f[role+".log"])
        check([r["event"] for r in rows] in (["identity","schedule"],["identity","schedule","ready"])
              and rows[1]["start_ns"]==start and all(r["run"]==run and r["utc_ns"]<start-12*P.S for r in rows)
              and rows[0]["image"]==L.IMAGE,"traffic_started")
    choices=L.lines(f["probe-choice.jsonl"])
    check(choices and all(r["age_us"]>1100000 for r in choices),"different_cause")
    signed=L.lines(f["proof.log"])
    check(signed and all(decode(T.b64(r["payload_b64"]))["status"]=="trusted" for r in signed),"stimulus")
    events=[decode(line) for line in f["control.log"].splitlines() if line.startswith(b"{")]
    check(len(events)>0 and len(events)%2==0,"control")
    last=None
    for i,(evt,cas) in enumerate(zip(events[::2],events[1::2]),1):
        check(evt["event"]=="trg31_decision" and cas["event"]=="trg32_journal_commit" and
              evt["generation"]==cas["generation"]==i and evt["state"]=="TRUSTED" and
              cas["post"][1]<start-12*P.S and cas["uid"]==ticket["scope"]["JournalUID"],"control")
        rec=T.verify_decision(cas["data"],ticket["scope"],ticket["created"])
        check(rec["State"]=="TRUSTED" and rec["Generation"]==i and
              rec["Digest"] in {s["digest"] for s in signed},"grant_only")
        last=rec
    # The former issuer can renew the grant while the deployment is being retired.
    # Preserve the last independent seal. Do not equate it with the last log entry.
    seal=(folder/"journal.private.json").read_bytes()
    env=decode(seal)
    snap=decode(env["snapshot"])
    check(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
          "journal_namespace","scope","run","phase")),"seal_crosslink")
    j=snap["journal"]
    check(j["uid"]==ticket["scope"]["JournalUID"] and j["name"]==run and
          j["namespace"]=="trg31-hc-u" and j["rv"] and env["archive_name"]==run+"-seal-"+j["uid"]
          and env["archive_uid"]!=j["uid"] and env["archive_rv"],"seal_identity")
    final=T.verify_decision(j["data"],ticket["scope"],ticket["created"])
    check(final["Binding"]==last["Binding"] and final["Generation"]>=last["Generation"]
          and final["State"]=="TRUSTED" and P.A.nanos(final["Decided"])<start,"sealed_state")
    if run==FST:
        check(data["sha256"]==ARCHIVE and sha(seal)==SEAL,"first_attempt")
    return run,dict(series=EXPERIMENT,source_run=run,source_sha256=data["sha256"],
          source_seal_sha256=sha(seal),reason="preflight_only_no_fresh_grant",retry_of=data["sha256"])

def links(folders):
    old={}
    for folder in folders:
        run,record=preflight(folder)
        check(run not in old,"duplicate_parent")
        old[run]=record
    check(FST in old,"missing_preflight")
    return {p["id"]+"-r2":old.get(p["id"],dict(series=EXPERIMENT,source_run=p["id"],
           source_sha256=None,source_seal_sha256=None,retry_of=None,reason="new_physical_pair"))
           for p in P.H.positions() if p["pair"]!=1}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--parents",nargs="+",type=Path,required=True)
    p.add_argument("--control",required=True)
    p.add_argument("--http",required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    print(E.write(a.out,E.assemble(links(a.parents),a.control,a.http,v2=True)))
