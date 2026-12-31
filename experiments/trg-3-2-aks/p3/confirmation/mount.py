"""Two separate one-worker waves on the exact frozen early-read collector."""
from hashlib import sha256
from pathlib import Path

PINS={
    "wave.py":"9370f72686f8e86ca6c516f14681ec9003d85b23628f07956b0360ee37051e48",
    "evaluate.py":"acfd23090025fe5c747e3069b26c22655f57a4967fe0b8ecb6d46cb11cdb3ff7",
    "dual.py":"537f32d620300c12bb1d378822e12acb1c407a9c698e4b8177b4ed4d7f9e5bb0",
}


def edit(s,a,b,n=1):
    if s.count(a)!=n:
        raise ValueError("unapproved collector source "+a[:40])
    return s.replace(a,b)


def derive(name,payload):
    if sha256(payload).hexdigest()!=PINS[name]:
        raise ValueError("wrong parent "+name)
    s=payload.decode()
    if name=="wave.py":
        s=edit(s,"d32p3","d32p3r",6)
        s=edit(s,'f"pg-{rank:02d}"','f"pr-{rank:02d}"',2)
        s=edit(s,'"mount32.py","reference/p3v2/audit.py"','"mount32.py","retry_mount.py","reference/p3v2/audit.py"')
        s=edit(s,'first==last and first in mount32.PINS','first==last and first in (15,17) and first in mount32.PINS')
        s=edit(s,'print("P3_32_PROFILE",len(mount32.PINS)','print("P3_32R_PROFILE",2')
        s=edit(s,'self.event("barrier",stamp(),len(jobs))',
               'gate=self.event("barrier",stamp(),len(jobs))')
        s=edit(s,'deadline_read=now()+58*S+S//2',
               'deadline_read=now()+58*S+S//2\n            confirm_at=gate["end"][2]+59*S+700_000_000')
        s=edit(s,'                    deadline_read=None',
               '''                    deadline_read=None
                if confirm_at and now()>=confirm_at:
                    lease.snapshot(self,"confirmation32")
                    confirm_at=None''')
        # Preserve the original HTTP status poll cycle. Use spare sleep
        # only for the additional LIST, never backfill a delayed sample.
        s=edit(s,'                time.sleep(max(0,(due+S//4-now())/S))',
               '''                if confirm_at and now()<confirm_at<=due+S//4:
                    time.sleep(max(0,(confirm_at-now())/S))
                    lease.snapshot(self,"confirmation32")
                    confirm_at=None
                time.sleep(max(0,(due+S//4-now())/S))''')
    elif name=="evaluate.py":
        s=edit(s,'f"pg-{doc','f"pr-{doc')
    else:
        s=edit(s,'"d32p3/"','"d32p3r/"')
    compile(s,name,"exec")
    return s.encode()


if __name__=="__main__":
    for name in PINS:
        path=Path("/p5")/name
        content=derive(name,path.read_bytes())
        path.write_bytes(content)
        print("P3_32R",name,sha256(content).hexdigest())
