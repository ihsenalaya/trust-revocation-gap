"""Build contexts. The only payloads sent to an image builder are listed here."""
import hashlib,io,sys,tarfile,json
from pathlib import Path
BASE='gcr.io/distroless/python3-debian12@sha256:0f8ca62dea61023c1fe02e445bd154ee02b2d97aec377f965ae3c641ec838e61'
def contexts(control,agent,dest):
    traffic=Path(__file__).resolve().parents[1]/'traffic'
    dest.mkdir()
    out={}
    for role,base,paths,entry in [
        ('control','scratch',{'trg-bg':control/'trg-bg'},['/trg-bg']),
        ('agent','scratch',{k:agent/k for k in ('trg-agent','trg31.o','trg31r.o')},['/trg-agent']),
        ('bench',BASE,{'opt/bg/traffic/'+k:traffic/k for k in ('spec.py','serve.py')},['/usr/bin/python3'])]:
        d=dest/role
        d.mkdir()
        hashes={}
        with tarfile.open(d/'files.tar','x',format=tarfile.USTAR_FORMAT) as t:
            for n,p in paths.items():
                b=p.read_bytes()
                if not b or p.is_symlink() or any(b'PRIVATE KEY' in line and line.startswith(b'-----BEGIN ') for line in b.splitlines()):raise ValueError(n)
                f=tarfile.TarInfo(n)
                f.size=len(b)
                f.mode=0o555 if '.' not in n else 0o444
                t.addfile(f,io.BytesIO(b))
                hashes[n]=hashlib.sha256(b).hexdigest()
        text=f'FROM {base}\nADD files.tar /\nENTRYPOINT {json.dumps(entry)}\n'
        (d/'Dockerfile').write_text(text)
        out[role]=dict(base=base,files=hashes,context={k.name:hashlib.sha256(k.read_bytes()).hexdigest() for k in d.iterdir()})
    print(json.dumps(out,indent=2))
if __name__=='__main__':contexts(*map(Path,sys.argv[1:]))
