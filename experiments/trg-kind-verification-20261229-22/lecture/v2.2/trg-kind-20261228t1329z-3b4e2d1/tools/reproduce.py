"""Reference checks and regeneration in fresh directories. No Kubernetes or cloud access."""
import tempfile,hashlib,subprocess as sp,sys,os,json,shutil,contextlib,xml.etree.ElementTree as ET
from pathlib import Path
import history,matrix,panels
R=Path(__file__).resolve().parents[1]
def run(*a,dir=R):
    p=sp.run(a,cwd=dir,stdout=sp.PIPE,stderr=sp.STDOUT,text=True)
    if p.returncode:
        print(p.stdout[-1800:])
        p.check_returncode()
    return p.stdout
def identical(x,y):
    if not y.is_file()or x.read_bytes()!=y.read_bytes():raise ValueError('drift '+str(x.relative_to(R)))
def main():
    os.chdir(R)
    if sys.flags.optimize:raise ValueError('assertions must be enabled')
    (R/'tmp').mkdir(exist_ok=True,mode=0o700)
    with tempfile.TemporaryDirectory(dir=R/'tmp',prefix='verify-')as tmp:
        target=Path(tmp)
        hist=target/'hist';fig=target/'fig';plans=target/'plans';tables=target/'tables'
        for f in (hist,fig,plans,tables):f.mkdir(mode=0o700)
        matrix.generate(target,plans)
        for f in list(plans.iterdir())+[x for x in target.iterdir()if x.is_file()]:identical(f,R/f.relative_to(target))
        print("identity and queues OK",flush=True)
        history.analyze(hist)
        for tag in ('p14','p3','p5'):
            run(sys.executable,'-B',f'tools/{tag}_review.py','--out',str(target/tag))
            print(tag,'reconstructed',flush=True)
        for folder in (hist,target/'p14',target/'p3',target/'p5'):
            for d in folder.iterdir():
                if d.is_file():shutil.copyfile(d,tables/d.name)
        panels.make(tables,tables,fig,target)
        for d in fig.iterdir():ET.parse(d)
        for d,orig in [(tables,R/'derived'),(fig,R/'figures')]:
            if set(f.name for f in d.iterdir())!=set(f.name for f in orig.iterdir()):raise ValueError('file set drift')
            for f in d.iterdir():identical(f,orig/f.name)
            print(orig.name,len(list(d.iterdir())),'byte-identical')
        print('fresh reproduction OK')
if __name__=='__main__':main()
