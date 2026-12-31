"""Assemble HTTP v03. Only `/clock` excludes TCP setup from the UTC exchange bracket."""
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
    # Bracket the GET itself on an already-connected clock socket. No change
    # to the observation from submission through full reply, or the four flows.
    prefix,clock=p.read_bytes().split(b'func syncClock(dest string, seq int) error {')
    if not clock.startswith(b'\n\tbefore := stamp()\n\tc, e := dial('):raise ValueError('timer')
    clock=clock.replace(b'\n\tbefore := stamp()',b'',1)
    emit=b'\tif _, e = fmt.Fprintf(c, "GET /clock'
    if clock.count(emit)!=1:raise ValueError('clock request')
    clock=clock.replace(emit,b'\tbefore := stamp()\n'+emit)
    p.write_bytes(prefix+b'func syncClock(dest string, seq int) error {'+clock)
    h=hashlib.sha256()
    for path in sorted(dst.rglob("*")):
        if path.is_file():
            h.update((hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.relative_to(dst).as_posix()+"\n").encode())
    print(h.hexdigest())
