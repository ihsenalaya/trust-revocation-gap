"""Slot 08 only. Use both locked H5R images, the joined preflight and the original pair review."""
import argparse, json, re, subprocess, sys, types
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE=HERE.parent
sys.path[:0]=[str(BASE/'equal'),str(BASE)]
import match as M
import make as R
import pins
from make import sha,need,replace,E
from match import G

INCIDENT="nv32h-08-1-h5m"
ARCHIVE="e4eb6bcf658f6e1dfb5ab278728214a8210c0d1e195d74d9a6af6b14f6f777f1"
SEAL="ac966b8da286d6d95a29c1b5b708adba79d860b2dccdd70ea17df3d2df241350"
SCRIPT="f9a0c94fcdc6ddc1003f190eb416b02df2817d38f479a2898a40b38a825bb0c4"
RUNS=["nv32h-08-1-h5r","nv32h-08-2-h5r"]
MATCH="e5d5768e92e62b76179d1e5ac47ada6cd0564c9fc6ee709d6c9512732bc8a940"
JOIN="dbb1391ef21f782cf0778bf4bd2af52ee37696275fbc3574c7ae3668b079956e"

for filename,digest in (
    ("equal/eligibility.py","2a7d109426195deda0409f2e4cc33622d1036b8e261f16d6bf76d059c5d4ce1a"),
    ("equal/sources.py","5ea3d08bf2c05abf57914fc0321bcf14511c570348b841085468c28a443f9c7a"),
    ("equal/frozen.py","a953ffa35010108209c4e4c8b07a6abc937b6dcf8d56db6ceca364ce50f1af80"),
    ("pins.py","29cf77e0fb2a2b51438c439f5b0e02f0a7d3581b3fd18079b4b7cbd3bdffb4aa")):
    need(sha(G.raw(BASE/filename).replace(b"\r\n",b"\n"))==digest,"parent_digest")

def source(name):
    data=G.raw(BASE/name).replace(b"\r\n",b"\n")
    need(sha(data)==M.S.PINS[name],"source")
    return data.decode()

def runs(n):
    need(type(n) is int and n==8,"pair")
    return RUNS

def certificate():
    need(ARCHIVE!=SEAL and all(re.fullmatch('[0-9a-f]{64}',x) for x in (ARCHIVE,SEAL)),"missing_seals")
    return dict(schema="h5r-reader-recovery-v1",pair=8,parents=G.certify(8,G.EIGHT)["parents"],
                incident=[INCIDENT,"reader_timeout",ARCHIVE,SEAL])

class Lineage:
    def __init__(self,cert):
        self.n=8
        self.runs=runs(self.n)
        self.cert=certificate()
        need(cert==self.cert,"lineage")
    def link(self,run):
        need(run in RUNS,"foreign_slot")
        retry=run==RUNS[0]
        return dict(run=run,source_run=INCIDENT,source_sha256=ARCHIVE,source_seal_sha256=SEAL,
                    retry_of=ARCHIVE if retry else None,reason="reader_timeout" if retry else "paired_unstarted",
                    eligibility_sha256=sha(E.pack(self.cert)))

def folder(root,run):
    return root/("comparison-"+run+"-np15")

def audit(o):
    # Recheck both H5 archives exactly as on the first attempt. Only the two
    # already rendered rescue slots may coexist with their own parents.
    o.pair=8
    original=G.old_files
    def slots(root,prefix):
        for d in original(root,prefix):
            if prefix not in RUNS:
                yield d
                continue
            need(d==folder(root,prefix) and sha(G.raw(d/"run.sh"))==SCRIPT and
                 json.loads(G.raw(d/"case.json"))["run"]==prefix,"foreign_attempt")
    G.old_files=slots
    try:
        need(G.clock(o)==G.certify(8,G.EIGHT),"h5_parents")
    finally:
        G.old_files=original

def incident(o):
    d=folder(o.captures,INCIDENT)
    need(list(G.old_files(o.captures,INCIDENT))==[d] and
         not list(o.captures.glob("comparison-nv32h-08-2-h5m-np*")),"other_attempt")
    read=lambda p:G.raw(d/p)
    old=G.Lineage(G.certify(8,G.EIGHT))
    launch=M.launcher(old,M.pinset())
    live=launch.scope().lock(o.retry_tools)
    sys.path.insert(0,str(live))
    import retirement as T
    need(Path(T.__file__).resolve().parent==live,"reader_origin")
    doc=T.decode(read("dual.json"))
    need(set(doc)=={"run","left","right","sha256"} and doc["run"]==INCIDENT and
         doc["sha256"]==ARCHIVE and sha(read("journal.private.json"))==SEAL,"sealed_hashes")
    raw=T.b64(doc["left"])
    need(sha(raw)==ARCHIVE and all(read("retrieved/"+k+".tar")==raw
         for k in ("account0","account1","capture")),"copies")
    # open.json was observed during recovery. It binds the recovered objects
    # but does not establish a baseline or authorize counting this attempt.
    ticket=T.prepare(doc)
    files=T.L.archive(raw,ARCHIVE,INCIDENT)
    plan=T.decode(files["render.json"])
    need(plan==T.decode(read("case.json")) and plan["campaign"]=="nv32h-h5m" and
         sha(read("run.sh"))==JOIN and plan["phase"]=="comparison" and
         plan["leaf"].endswith("/trg/nv32-http@"+M.F.HTTP) and
         plan["controlImage"].endswith("/trg/nv32-control@"+M.F.CONTROL),"old_assignment")
    need(ticket["status"]["stage"]=="recovered-reader-timeout" and ticket["status"]["exit"]==2
         and b"TimeoutError: The read operation timed out" in files["reader.log"],"reader_failure")
    record=T.decode(read("journal.private.json"))
    snapshot=T.decode(record["snapshot"])
    need(all(snapshot[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
         "journal_namespace","scope","run","phase")),"seal_crosslink")
    j=snapshot["journal"]
    need(j["uid"]==ticket["scope"]["JournalUID"] and j["name"]==INCIDENT and j["rv"] and
         j["namespace"]=="trg31-hc-u" and j["labels"]["trg32.io/link"]==INCIDENT and
         record["archive_name"]==INCIDENT+"-seal-"+j["uid"] and
         record["archive_uid"]!=j["uid"] and record["archive_rv"],"seal_identity")
    T.verify_decision(j["data"],ticket["scope"],ticket["created"])

def obtain(o):
    runs(o.pair)
    cert=certificate()
    need(o.original and o.captures and o.aks and o.retry_tools,"private_inputs")
    for mode in ("parents","incident"):
        args=[sys.executable,"-I","-B",str(Path(__file__).resolve()),mode]
        for k in ("original","captures","aks","retry_tools"):
            args.extend(["--"+k.replace("_","-"),str(getattr(o,k))])
        r=subprocess.run(args,capture_output=True)
        need(r.returncode==0 and r.stdout.strip()==sha(E.pack(cert)).encode(),mode+"_check")
    return Lineage(cert)

def module():
    # Keep the frozen trial, join, public checks and verification logic. Only
    # the physical edition, source lineage, pair selection and report text differ.
    raw=G.raw(BASE/"equal/match.py").replace(b"\r\n",b"\n")
    need(sha(raw)==MATCH,"parent")
    body=raw.decode()
    body=body[body.index("def pinset()"):].split('if __name__=="__main__"')[0]
    body=body[:body.index('    body=replace(body,"330adb')]+body[body.index("    body=body[:body.index('import parents"):]
    body=body.replace("h5m","h5r").replace("choices=range(2,9)","choices=[8]")
    body=replace(body,"    original,argv=arm.runner", """    need(sha(text.encode())==SCRIPT,"locked_script")
    original,argv=arm.runner""")
    body=replace(body,"    t=reviewer(l,pins)","    need(pins.SCRIPT==SCRIPT,'reviewer_pin')\n    t=reviewer(l,pins)")
    start=body.index('    body=body[:start]+(')
    stop=body.index('+body[end:]',start)
    caption="HTTP05-R. Le premier bras H5 reste conservé. Le second a échoué avant mesure. Le lecteur H5M a ensuite expiré sous trafic au premier bras. Les deux nouveaux bras H5R emploient les mêmes images et seuls leurs résultats sont appariés ici."
    body=body[:start]+"    body=body[:start]+"+repr(caption)+body[stop:]
    S=types.SimpleNamespace(derive=M.S.derive,source=source,M=R,C=R.C,E=E)
    F=types.SimpleNamespace(**vars(pins),PAIR="d7b030cf20312c64110b6ca1fc12cbedaaf0a260b6c4f4f8a72de2fe0066f9db")
    gate=types.SimpleNamespace(arguments=G.arguments,raw=G.raw,obtain=obtain,Lineage=Lineage,
                               EIGHT=G.EIGHT,runs=runs)
    return S.derive("check.py",body,S=S,G=gate,F=F,sha=sha,need=need,replace=replace,
                    types=types,re=re,sys=sys,argparse=argparse,Path=Path,json=json,SCRIPT=SCRIPT)

def main():
    if len(sys.argv)>1 and sys.argv[1] in ("parents","incident"):
        p=argparse.ArgumentParser(allow_abbrev=False)
        G.arguments(p)
        opt=p.parse_args(sys.argv[2:])
        (audit if sys.argv[1]=="parents" else incident)(opt)
        print(sha(E.pack(certificate())))
    else:
        module().main()

if __name__=="__main__":
    try:main()
    except Exception as e:
        print(str(e) if isinstance(e,ValueError) and re.fullmatch('[a-z_]{2,36}',str(e)) else type(e).__name__,file=sys.stderr)
        raise SystemExit(3)
