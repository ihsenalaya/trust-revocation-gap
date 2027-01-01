"""Same H blocks and reader with separate candidate, contract and run IDs."""
from pathlib import Path
import argparse, re, sys, tempfile
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'medium39'))
import prepare09
H=prepare09.prepare
one=H.one
BINARY=(HERE/'binary.sha256').read_text().strip()

def make(block,aks,dest,digest):
    if digest in (H.DIGEST_G,prepare09.DIGEST) or not re.fullmatch(r'sha256:[a-f0-9]{64}',digest):
        raise ValueError('distinct image required')
    with tempfile.TemporaryDirectory() as work:
        root=Path(work)/'h'
        (H if block=='h07' else prepare09).make(aks,root,prepare09.DIGEST)
        files={p.name:p.read_bytes().decode() for p in root.iterdir() if p.name!='SHA256SUMS'}
    for name,s in files.items():
        for old,new in (('A88H','A88I'),('A32H','A32I'),('adaptive88h','adaptive88i'),
                        ('adaptive32h-hg-v1','adaptive32i-hg-v1'),('a32h-','a32i-')):
            s=s.replace(old,new)
        files[name]=s
    files['layout.py']=one(one(files['layout.py'],H.binary,BINARY),prepare09.DIGEST,digest)
    files['trial.py']=one(files['trial.py'],'file_sha(Path("/adaptive88i"))==WINDOW',
        'file_sha(Path("/adaptive88h"))=="'+H.binary+'" and file_sha(Path("/adaptive88i"))==WINDOW')
    files['compare.py']=re.sub(r'\bh_','i_',one(files['compare.py'],'((a,"hg"),(z,"h"))','((a,"hg"),(z,"i"))'))
    for name,s in files.items():
        if name.endswith('.py'):compile(s,name,'exec')
    dest.mkdir(exist_ok=False)
    for name,s in files.items():
        with (dest/name).open('xb') as f:f.write(s.encode())
    (dest/'SHA256SUMS').write_bytes(''.join(sha256(s.encode()).hexdigest()+'  '+name+'\n'
        for name,s in sorted(files.items())).encode())

if __name__=='__main__':
    args=argparse.ArgumentParser()
    args.add_argument('block',choices=('h07','h09'))
    args.add_argument('aks',type=Path)
    args.add_argument('dest',type=Path)
    args.add_argument('digest')
    a=args.parse_args()
    make(a.block,a.aks,a.dest,a.digest)
