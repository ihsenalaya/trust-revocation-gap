"""Verify H5R captures, including their H5 parent, before releasing a complete pair."""
import argparse,sys,re
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import launch as L
from launch import E,A,H,base,sha,need,replace,pins

PAIR="d7b030cf20312c64110b6ca1fc12cbedaaf0a260b6c4f4f8a72de2fe0066f9db"

def projection(src):
    # The H5-Pool reader still checks transport receipts, plan, counts and timings.
    s=L.report_source(src)
    s=replace(s,'EXTRA={','EXTRA={"source_run","source_sha256","source_seal_sha256","retry_of","reason",')
    s=replace(s,'run=row["id"],tools_sha256=TOOLS,','**A.link(row["id"]),tools_sha256=TOOLS,')
    s=replace(s,'item=B.validate(row,pos,sha(B.pack(plan)))','''need(all(row[k]==(v or "") for k,v in A.link(row["run"]).items()),"lineage")
            item=B.validate(row,pos,sha(B.pack(plan)))''')
    s=replace(s,'lines.extend(["", "Transport H5-Pool.',
              '''lines.extend(["", "HTTP05-R. Cette édition sépare la reprise après interruption technique avant le trafic de la première exécution de son bras apparié. Les journaux d’origine restent réservés. Aucun résultat nominal H5 ne contribue à ce tableau.",
        "", "Transport H5-Pool.''')
    return s

def reviewer():
    path=HERE.parent
    s=replace(base("report_tail.py"),'nv32h-h5"','nv32h-h5r"',2)
    T=E.module(s,path/"report_tail.py")
    T.PAIR=PAIR
    s=replace(base("pool/review.py"),'import render as R\nimport report_tail as T','')
    s=replace(s,'-[12]-h5",run','-[12]-h5r",run')
    s=replace(s,'m=T.H.E.module(s,path)','m=T.H.E.module(projection(s),path)')
    s=replace(s,'LOAD=T.load','')
    V=E.module(s,path/"pool/review.py")
    V.T=T
    V.R=L
    V.POOL=pins.POOL
    V.SCRIPT=pins.SCRIPT
    V.projection=projection
    T.H=V.edition()
    T.H.A=A
    T.LOAD=T.H.load
    V.LOAD=T.load
    transport=V.transport
    def audit(files,row,decode):
        transport(files,row,decode)
        need(files["lineage.json"]==E.pack(A.link(row["id"])),"recorded_lineage")
    V.transport=audit
    T.load=V.load
    return T

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False,add_help=False)
    parser.add_argument("--original",type=Path)
    opt,rest=parser.parse_known_args()
    cli=argparse.ArgumentParser(allow_abbrev=False,add_help=False)
    cli.add_argument("--captures",type=Path)
    cli.add_argument("--single",type=Path)
    cli.add_argument("--public",action="store_true")
    cli.add_argument("--pairs",type=int,nargs="+")
    o,_=cli.parse_known_args(rest)
    if not o.public:
        need(opt.original,"original_required")
        if o.single:
            match=re.fullmatch(r"comparison-(nv32h-0[1-8]-[12]-h5r)-np15",o.single.parent.name)
            need(o.single.name=="dual.json" and match,"single_path")
            run=match[1]
            L.parent_check(opt.original,o.single.parent.parent,run)
            need(E.json.loads(o.single.read_bytes())["run"]==run,"single_identity")
        else:
            need(o.captures and o.pairs,"inputs")
            for n in o.pairs:L.parent_check(opt.original,o.captures,f"nv32h-{n:02}-1-h5r")
    else:need(not opt.original,"private_inputs")
    sys.argv[1:]=rest
    reviewer().main()

if __name__=="__main__":
    try:main()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-z_]{2,36}",str(exc)) else type(exc).__name__
        print("Rejeu refusé. "+reason,file=sys.stderr)
        raise SystemExit(3)
