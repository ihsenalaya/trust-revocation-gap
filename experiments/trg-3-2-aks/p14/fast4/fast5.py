"""Unique retry of Fast04. Same image, scripts, checks and thresholds. No live access."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import types
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
PRIOR_MANIFEST="567804349f019cf3eb4057aef9354e242ca83ee0f08a770bd484281ba0bc5c7d"
OPENING="356d7c8071b3be15ec8048074992ed18c4cb0a5e0e59bc52b3ca1352a04b1835"
RAW="1215747ab8280119ed211a52b91896128dfca97a797779bfee59b0967ef75968"
RESULT="cbd53880eb74b44450cb5688dd4eaf1e58affca8bbd7fc1638b9fc5b7f3b603d"
for relative,pin in (
 ("clock4.py","ea9ec6e9b69e82e052ff5efa739fc7be29a281a9f459bdaf26294030c5ce575a"),
 ("local.py","36ee89dd1762645953332b1ddd6ef568494da07f0b194f27ca7a7735905c5134"),
 ("fast4.py","d390f3915333cfdd5895695fee943947bb9fd5ffa2632b827ae51e0107395d3a"),
 ("../fast2/fast3.py","1585fca320f97099b760ada6e573a1ad72201ab3d74171d0585ebde15e40e9c0")):
    if hashlib.sha256((HERE/relative).read_bytes()).hexdigest()!=pin:raise ValueError("reader-pin")
import clock4
import local
f4=local.f
need,sha,pack=f4.need,f4.sha,f4.pack

def compose():
    # Build a separate module. Keep historical import state and readers untouched.
    p=f4.P/"fast2/fast3.py"
    source=p.read_text(encoding="utf-8")
    def replace(a,b):
        nonlocal source
        need(source.count(a)==1,"retry-reader-drift")
        source=source.replace(a,b)
    replace("import clockcheck","import clock4 as clockcheck")
    replace("import fast2 as v2","")
    replace('PREVIOUS="v32fast02"','PREVIOUS="v32fast04"')
    replace('d["plan"]["retry_of"]=="v32fast02"','d["plan"]["retry_of"]=="v32fast04"')
    source=source.replace('v32fast03','v32fast05')
    replace(local.prior.RAW,RAW)
    replace(local.prior.RESULT,RESULT)
    replace("mod=v2.compose()",'''mod=v2.v2.compose()
mod.STRATUM,mod.BINARY,mod.IMAGE=STRATUM,BINARY,IMAGE
mod.CONTEXT,mod.context_fast,mod.code,mod.first_proof=CONTEXT,v2.context_fast4,code,v2.first_proof''')
    replace('need(sha(a["raw.json.gz"])==RAW','need(sha(a["opening.json"])==OPENING and sha(a["raw.json.gz"])==RAW')
    replace("return dict(attempt=PREVIOUS,raw_sha256=RAW,result_sha256=RESULT,",
            "return dict(attempt=PREVIOUS,manifest_sha256=PRIOR_MANIFEST,opening_sha256=OPENING,raw_sha256=RAW,result_sha256=RESULT,")
    module=types.ModuleType("fast05_retry")
    module.__file__=str(p)
    module.v2=types.SimpleNamespace(**dict(vars(f4),parent=f4.v2.parent))
    module.OPENING,module.PRIOR_MANIFEST=OPENING,PRIOR_MANIFEST
    exec(compile(source,str(p),"exec"),module.__dict__)
    return module

f=compose()
ATTEMPT,PREVIOUS,UNIT,IMAGE,BINARY,CONTEXT,STRATUM=f.ATTEMPT,f.PREVIOUS,f.UNIT,f.IMAGE,f.BINARY,f.CONTEXT,f.STRATUM
verify,receipt,cleanup,unpack,profile=f.verify,f.receipt,f.cleanup,f.unpack,f.profile
predecessor,identity,binding,reader=f.predecessor,f.identity,f.binding,f.reader

def checked(args):
    raw=args.prior.read_bytes()
    need(sha(raw)==PRIOR_MANIFEST,"prior-manifest-pin")
    prior=json.loads(raw,object_pairs_hook=local.strict)
    old=local.plan(prior)
    need(old["attempt"]==PREVIOUS and old["unit"]==UNIT and old["retry_of"] is None and
         "retry_proof" not in old,"previous-scope")
    cid,nid=old["cluster_uid"],old["namespace_uid"]
    src=args.template.read_bytes()
    common=["--unit",UNIT,"--registry",old["registry"],"--nodes",*old["nodes"]]
    need(f4.render(args.aks_root,IMAGE,BINARY,cid,nid,["--attempt",PREVIOUS,*common],src)==prior,
         "previous-content")
    proof=args.clock_proof.read_bytes()
    need(sha(proof)==args.clock_sha,"clock-pin")
    link=binding(proof,old["nodes"])
    tail=["--clock-proof",str(args.clock_proof),"--attempt",ATTEMPT,"--retry-of",PREVIOUS,*common]
    bundle=f.render(args.aks_root,IMAGE,BINARY,cid,nid,tail,src)
    expected=local.plan(bundle)
    need(expected==dict(old,attempt=ATTEMPT,retry_of=PREVIOUS,retry_proof=link),"unexpected-plan-change")
    def normalized(obj,attempt):
        out=json.loads(pack(obj).decode().replace(attempt,"attempt"))
        cfg,=[x for x in out["items"] if x["kind"]=="ConfigMap" and x["metadata"]["namespace"]=="trg-q1"]
        cfg["data"].pop("input.json")
        return out
    need(len(bundle["items"])==len(prior["items"])==16 and
         normalized(bundle,ATTEMPT)==normalized(prior,PREVIOUS),"unexpected-object-change")
    return bundle,expected

def review(a,b,bundle,root):
    # Reuse the pinned private reader with the above retry module, not Fast04.
    fn=local.review
    return types.FunctionType(fn.__code__,dict(fn.__globals__,f=f),fn.__name__)(a,b,bundle,root)

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("mode",choices=("render","check","review"))
    for name in ("aks-root","prior","template","manifest","clock-proof"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--clock-sha",required=True)
    parser.add_argument("--copies",type=Path,nargs=2)
    a=parser.parse_args()
    need((a.mode=="review")==bool(a.copies),"review-copies")
    expected,inputs=checked(a)
    if a.mode=="render":
        with a.manifest.open("xb") as out:out.write(pack(expected))
    raw=a.manifest.read_bytes()
    need(raw==pack(expected),"manifest-drift")
    report=dict(attempt=ATTEMPT,retry_of=PREVIOUS,unit=UNIT,image_sha256=IMAGE,binary_sha256=BINARY,
                input_sha256=sha(pack(inputs)),manifest_sha256=sha(raw),prior_sha256=PRIOR_MANIFEST,
                clock_sha256=a.clock_sha,previous_raw_sha256=RAW,previous_result_sha256=RESULT,
                same_scope=True,prior_checked=True)
    if a.mode=="review":
        need(not a.copies[0].samefile(a.copies[1]),"distinct-copies")
        names=("opening.json","raw.json.gz","result.json")
        for k in names:need(not (a.copies[0]/k).samefile(a.copies[1]/k),"distinct-files")
        files=[{k:(p/k).read_bytes() for k in names} for p in a.copies]
        report,_=review(*files,expected,a.aks_root)
    print(json.dumps(report,indent=2))

if __name__=="__main__":main()
