"""Materialise an isolated HG retest using the published window binary and HG replay."""
import argparse
import hashlib
from pathlib import Path

PINS = {
    "window":"2dd977ce99fe7db73831e50db73b8305cfc9edfd9f09f72a2e9c6b0d38869d23",
    "deadlines":"ceab85ec3eea3e4253e80174a594c9cd510914fec5f7c4088106bb51595fd7f4",
}
DIGEST = "sha256:6aaa9d5b9981538ca48ee816bf8880e30564cde5c33d1d76e482a6555b44ea4a"
RANKS = {5:38, 6:40, 7:39, 8:41, 9:43, 10:42}
MATRIX = {f"h{k:02}":(v,v,k,["A88B"]) for k,v in RANKS.items()}

def sha(b):
    return hashlib.sha256(b).hexdigest()

def one(text,old,new):
    if text.count(old)!=1:
        raise ValueError(f"source mismatch {old!r}")
    return text.replace(old,new)

def parent(aks,variant,name):
    d=aks/"adaptive88"/variant
    manifest=(d/"SHA256SUMS").read_bytes()
    if sha(manifest)!=PINS[variant]:
        raise ValueError("parent manifest")
    pin,=[s.split("  ")[0] for s in manifest.decode().splitlines() if s.endswith("  "+name)]
    b=(d/name).read_bytes()
    if sha(b)!=pin:
        raise ValueError("parent "+name)
    return b.decode()

def make(aks,dest):
    aks=Path(aks).resolve(strict=True)
    dest=Path(dest)
    out={}
    for variant,files in [
        ("window",("layout.py","trial.py","review.py","table.py","tails.py")),
        ("deadlines",("render.py","render.ps1","cleanup.py"))]:
        for f in files:
            text=parent(aks,variant,f)
            if variant=="deadlines":
                text=text.replace("adaptive88c@","adaptive88b@").replace("A88C","A32B").replace("a88c-","a32b-")
                text=text.replace('"s120","s180"',",".join('"'+k+'"' for k in MATRIX))
            if f in ("render.py","review.py"):
                text=one(text,"AKS=HERE.parents[1]","AKS=Path("+repr(str(aks))+")")
            out[f]=text

    text=out["layout.py"]
    text=text[:text.index("# First two")] + (
        f"MATRIX={MATRIX!r}\n"
        'FAMILY="adaptive32b-hg-v1"\n'
        f"DIGEST={DIGEST!r}\n") + text[text.index("LIMIT="):]
    text=text.replace("Paired Azure stress extension","Single-arm HG follow-up")
    text=one(text,"a88b-{block}","a32b-{block}")
    text=one(text,"budget=int(block[1:])","budget=120 if stimulus in (7,9) else 180")
    out["layout.py"]=one(text,"return layout(opt.block","need(opt.digest==DIGEST,'image')\n    return layout(opt.block")
    text=one(out["trial.py"],'len(rec["attempts"])==3','len(rec["attempts"])==1')
    out["trial.py"]=text.replace("Direct AKS triplet","Direct AKS Adaptive repeat")
    text=one(out["review.py"],'len(r["attempts"])==3','len(r["attempts"])==1')
    text=one(text,"a88/a88b-","a88/a32b-")
    text=one(text,"def overhead(",'''def peak(starts,width):
    # All source GET starts in each half-open interval. No evenly-spaced assumption.
    left=best=0
    for right,end in enumerate(starts):
        while starts[left]<=end-width:
            left+=1
        best=max(best,right-left+1)
    return best


def overhead(''')
    text=one(text,'return dict(cpu_s=', '''starts=sorted(h.bounds(r)[0] for r in gets)
    return dict(peak_get_60s=peak(starts,60*10**9),cpu_s=''')
    text=one(text,'need(extra["source_get"]==', '''extra["within_60s_budget"]=extra["peak_get_60s"]<=d["budget"]
        extra["within_72s_budget"]=extra["source_get"]<=d["budget"]*6//5
        need(extra["source_get"]==''')
    # The slot reserves K8s names. The original HG stimulus defines the source version.
    text=one(text,'link["version_source"]=="2.2-kind"', 'link["version_source"]=="1.0" and link["position_source"]=={5:36,6:38,7:47,8:49,9:60,10:61}[orig]')
    text=one(text,'h.VERSIONS["2.2-kind"]','h.VERSIONS["1.0"]')
    out["review.py"]=text
    text=one(out["table.py"],'len(report["arms"])==3','len(report["arms"])==1')
    out["table.py"]=text.replace("triplets","runs").replace('"triplet"','"run"')
    for f,text in out.items():
        if f.endswith(".py"):
            compile(text,f,"exec")
    dest.mkdir(exist_ok=False)
    for f,text in out.items():
        (dest/f).write_bytes(text.encode())
    (dest/"SHA256SUMS").write_bytes("".join(sha(text.encode())+"  "+f+"\n" for f,text in sorted(out.items())).encode())

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,required=True)
    p.add_argument("--dest",type=Path,required=True)
    args=p.parse_args()
    make(args.aks_root,args.dest)
