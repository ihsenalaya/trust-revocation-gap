"""Same wired positions, client survives the final status read without emitting more probes."""
import contextlib,hashlib,io,sys
from pathlib import Path
src=Path(__file__).resolve().parent
sys.path.insert(0,str(src))
import httpcontext

if __name__=="__main__":
    dst=Path(sys.argv[1])
    with contextlib.redirect_stdout(io.StringIO()):
        httpcontext.assemble(dst)
    p=dst/"web.go"
    old=b'\t\twg.Wait()\n\t\treturn nil'
    raw=p.read_bytes()
    if raw.count(old)!=1: raise ValueError("base")
    p.write_bytes(raw.replace(old,b'\t\twg.Wait()\n\t\twait(base + 83e9)\n\t\treturn nil'))
    h=hashlib.sha256()
    for path in sorted(dst.rglob("*")):
        if path.is_file():
            h.update((hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.relative_to(dst).as_posix()+"\n").encode())
    print(h.hexdigest())
