"""02-2 alone. Keep 02-1's verified observation, no replacement of previous journals."""
from pathlib import Path
import argparse,sys,types,json,subprocess
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import parent02 as A
import launch as L
from make import need,replace
from make import sha,E
SCRIPT="562befac4e9bbeb6ce3f1685f633bfbfae510a370b78b2392192db63a82ff1a9"
def runner():
    p=HERE.parent/"launch.py"
    source=p.read_bytes().replace(b"\r\n",b"\n")
    need(sha(source)=="6a313a8b2739d9a3965fbb7180c0fa69daf84ee8d0d0f336b7a4fd19f829d5b5","parent_launcher")
    s=replace(source.decode(),'runs=sorted({k[:-4]+str(j)+"-h5r" for k in A.INCIDENTS for j in (1,2)})','runs=[A.RETRY]')
    renderer=E.module(s,p)
    renderer.A=A
    return renderer

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("original","captures","tools","aks","out"):cli.add_argument("--"+k,type=Path,required=True)
    cli.add_argument("--run",choices=[A.RETRY],required=True)
    o,rest=cli.parse_known_args()
    need(o.out.absolute()==o.captures.absolute()/("comparison-"+o.run+"-np15")
        and not any(o.captures.glob("comparison-"+o.run+"-np*")),"duplicate")
    args=[sys.executable,"-I","-B",str(HERE/"parent02.py"),"--original",str(o.original),
          "--captures",str(o.captures),"--aks",str(o.aks)]
    check=subprocess.run(args,capture_output=True)
    need(check.returncode==0 and json.loads(check.stdout)==A.link(o.run),"parent_eligibility")
    R=runner()
    text,arm=R.script(o.tools)
    need(sha(text.encode())==SCRIPT and R.transport()[0]==L.pins.POOL,"launcher")
    arm.runner=lambda:text
    arm.HOST_TELEMETRY=True
    sys.argv[1:]=["--out",str(o.out),"--run",o.run,*rest]
    arm.main()
if __name__=="__main__":main()
