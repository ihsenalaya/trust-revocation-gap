"""Only after a locked, successful review. Excludes credentials, caches and kubeconfigs."""
from pathlib import Path
import os,json,sys,hashlib,shutil
R=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'continuation'))
from src import runner,lab
lease=lab.activate()
lab.verify_inputs()
lab.preflight()
records,pending=runner.validate(runner.journal())
lab.ok(not pending,'pending recovery')
for r in records.values():runner.replay(r)
dest=R/('backup-'+lab.LANE)
files=[f for name in ('logs','raw','pilots','inventory') for f in (lab.ROOT/name).rglob('*') if f.is_file()]
lab.ok(lab.check_space()[0]>1500+sum(f.stat().st_size for f in files)//2**20,'backup capacity')
dest.mkdir(mode=0o700,exist_ok=False)
def sha(f):
    with open(f,'rb')as a:return hashlib.file_digest(a,'sha256').hexdigest()
with (dest/'SHA256SUMS').open('x')as m:
    for f in sorted(files):
        lab.ok(f.resolve()==f,'link')
        rel=f.relative_to(lab.ROOT)
        target=dest/rel
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(f,target)
        h=sha(f)
        lab.ok(sha(target)==h,'backup divergence')
        print(h,'',str(rel),file=m)
    m.flush();os.fsync(m.fileno())
print(len(files),'backed up')
