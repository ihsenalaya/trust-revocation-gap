"""Rejeu isolé complet sur tmpfs. Aucune modification du répertoire audité."""
from pathlib import Path
import tempfile,hashlib,shutil,os,subprocess,re,sys
def require(x):
    if not x:raise ValueError("unsafe replay preparation")
B=Path(os.environ['R'])/'baseline'
ram=Path('/dev/shm')
require(subprocess.check_output(['stat','-fc','%T',str(ram)],text=True).strip()=='tmpfs')
require(shutil.disk_usage(ram).free>512*2**20 and int(re.search(r'MemAvailable:\s+([0-9]+)',Path('/proc/meminfo').read_text())[1])>3000*1024)
names=['SHA256SUMS']+[x.split('  ',1)[1]for x in (B/'SHA256SUMS').read_text().splitlines()]
require(len(set(names))==len(names)==1823)
with tempfile.TemporaryDirectory(dir=ram)as d:
    dest=Path(d)/B.name
    for name in names:
        f=B/name
        require(f.resolve()==f and B in f.parents and '..' not in f.parts)
        path=dest/name
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        shutil.copyfile(f,path)
    (dest/'tmp').mkdir(mode=0o700,exist_ok=True)
    env={**os.environ,'TMPDIR':str(dest/'tmp'),'PYTHONDONTWRITEBYTECODE':'1'}
    for args in [['sha256sum','--quiet','-c','SHA256SUMS'],[sys.executable,'-B','tools/replay.py','derivedLocal'],[sys.executable,'-B','tools/replay.py','--check','derivedLocal']]:
        subprocess.run(args,cwd=dest,env=env,check=True)
    require(sum(f.is_file() for f in (dest/'tmp/derivedLocal').rglob('*'))==45)
    print('fresh tmpfs baseline verified')
