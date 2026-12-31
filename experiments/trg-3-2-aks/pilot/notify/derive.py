"""Derive a fresh private HTTP edition. Never edit a sealed acquisition or plan."""
from pathlib import Path
import argparse,hashlib,json,sys,re
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from relay import once

SIGN="sha256:c0f77c1c2fa6b52ed3586416a0703cece0410daff6f954c8b223c328f575dc8b"
CTRL="sha256:f157393fc81da4f3bf07a5afcc7802e56731f94518fe95a8c336c7a713d70b3b"
BOTH="sha256:c867f1bce559d8b70dbf71c9bc2f0c23b03b7c4662d06a11e18ef966129a7787"
def need(ok):
    if not ok: raise ValueError("unapproved edition")
def sha(b):return hashlib.sha256(b).hexdigest()

def adapt(files,pins):
    out=dict(files)
    def replace(name,a,b):
        out[name]=once(out[name].decode(),a,b).encode()
    if pins:
        need(len(pins)==len(set(pins))==3 and all(re.fullmatch("sha256:[a-f0-9]{64}",v) and
              v not in (SIGN,CTRL,BOTH) for v in pins))
        for name in ("neuvector/live/arm.py","neuvector/live/read_live.py"):
            replace(name,SIGN,pins[0]);replace(name,CTRL,pins[1])
        replace("pilot/contribution/combined/build.py",BOTH,pins[2])
    for name in ("handoff.py","relay.py"):
        target="pilot/contribution/"+name
        need(target not in files)
        out[target]=(HERE/name).read_bytes().replace(b"\r\n",b"\n")
    # Keep a pristine internal renderer so combined applies its policy guards
    # before the new handoff, never twice. Both replayers call render().
    for name,is_combined in (("pilot/contribution/render.py",False),
                             ("pilot/contribution/combined/build.py",True)):
        if is_combined:
            replace(name,"files=B.render(","files=B.base_render(")
        else:
            replace(name,'sys.path.insert(0,str(LIVE))','sys.path.insert(0,str(HERE))\nsys.path.insert(0,str(LIVE))')
        signature="def render(run,nodes,registry,campaign,observer):"
        replace(name,signature,signature+'\n    import relay\n    return relay.adapt(base_render(run,nodes,registry,campaign,observer),'+str(is_combined)+')\n\ndef base_render(run,nodes,registry,campaign,observer):')
    return out

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--private-root",type=Path,required=True)
    p.add_argument("--lock-sha256",required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--images",nargs=3,metavar=("GRANT","CONTROL","INTEGRATED"))
    o=p.parse_args()
    base=o.private_root.resolve()
    raw=(base/"HTTP05.lock.json").read_bytes()
    need(sha(raw)==o.lock_sha256)
    lock=json.loads(raw)
    need(lock["study"]=="HTTP05")
    files={}
    for name,digest in lock["files"].items():
        path=(base/name).resolve()
        need(base in path.parents and not (base/name).is_symlink())
        b=path.read_bytes().replace(b"\r\n",b"\n")
        need(sha(b)==digest)
        files[name]=b
    out=adapt({k[8:]:v for k,v in files.items() if k.startswith("edition/")},o.images)
    files.update({"edition/"+k:v for k,v in out.items()})
    o.out.mkdir(mode=0o700,exist_ok=False)
    for k,b in files.items():
        dest=o.out/k
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open("xb") as h:h.write(b)
    receipt=dict(study="HTTP05-notify",base=o.lock_sha256,images=o.images,
                 files={k:sha(v) for k,v in files.items()})
    b=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
    (o.out/"notify.lock.json").write_bytes(b)
    print(sha(b))
if __name__=="__main__":main()

