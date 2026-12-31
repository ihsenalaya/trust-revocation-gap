"""H5R. Render from the locked np15 runner after one isolated review of H5."""
import argparse,subprocess,sys,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import parents as A
import pins
from make import H,C,E,sha,need,replace,base

def parent_check(original,captures,run,launch=False):
    args=[sys.executable,"-I","-B",str(HERE/"parents.py"),"--original",str(original),
          "--captures",str(captures),"--run",run]
    if launch:args.append("--launch")
    check=subprocess.run(args,capture_output=True)
    need(check.returncode==0 and json.loads(check.stdout)==A.link(run),"preflight_receipt")

def transport():
    raw=replace(base("pool/transport.sh"),"-[12]-h5$","-[12]-h5r$")
    pin=sha(raw.encode())
    return pin,replace(raw,"VERSION_HERE",pin)

def report_source(s):
    # Every name, campaign and counting field belongs to this edition only.
    s=s.replace("h5","h5r").replace("BILAN_H5_","BILAN_H5R_")
    for old,new in ((H.HTTP,pins.HTTP),(H.CONTROL,pins.CONTROL),(H.TOOLS,pins.TOOLS),(H.PLAN,sha(C.PLAN))):
        s=replace(s,old,new)
    return s

def scope():
    return E.module(report_source(base("report.py")),H.__file__)

def script(tools):
    p=HERE.parent/"pool/render.py"
    source=replace(base("pool/render.py"),"nv32h-h5 ]]","nv32h-h5r ]]")
    render=E.module(source,p)
    render.PARENT="330adb0923a751adcdd99ae2eb8832be48909d1eefcd5ff7003bff3f4d3c3a7d"
    render.H=scope()
    render.transport=transport
    s,arm=render.script(tools)
    # Seal the admission to this physical pair in the same capture as the four streams.
    # Reject any slot which did not clear the local evidence gate.
    eligibility=["case \"$run\" in"]
    runs=sorted({k[:-4]+str(j)+"-h5r" for k in A.INCIDENTS for j in (1,2)})
    for run in runs:
        record=E.pack(A.link(run)).decode().strip()
        need("'" not in record,"lineage_quote")
        eligibility.append(run+") printf '%s\\n' '"+record+"' > \"$run/lineage.json\" ;;")
    eligibility.extend(["*) exit 4 ;;","esac"])
    s=replace(s,"inventory initial\npool_start","\n".join(eligibility)+"\ninventory initial\npool_start")
    s=replace(s,"[[ $phase == comparison && $campaign == nv32h-h5r ]]",
              "[[ $phase == comparison && $campaign == nv32h-h5r ]]\ncase \"$run\" in "+
              "|".join(runs)+") : ;; *) exit 4 ;; esac")
    return s,arm

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","captures","tools","out"):cli.add_argument("--"+k,type=Path,required=True)
    cli.add_argument("--run",required=True)
    o,rest=cli.parse_known_args()
    need(o.out.absolute()==o.captures.absolute()/("comparison-"+o.run+"-np15"),"storage")
    parent_check(o.original,o.captures,o.run,True)
    text,arm=script(o.tools)
    need(sha(text.encode())==pins.SCRIPT and transport()[0]==pins.POOL,"launcher")
    arm.runner=lambda:text
    arm.HOST_TELEMETRY=True
    sys.argv[1:]=["--out",str(o.out),"--run",o.run,*rest]
    arm.main()

if __name__=="__main__":main()
