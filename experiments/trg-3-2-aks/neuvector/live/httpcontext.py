"""Project a separate HTTP edition of the AKS scoped leaf without editing the TCP edition."""
import sys
import hashlib
import json
from pathlib import Path
import contextlib
import io
HERE=Path(__file__).resolve().parent
SCOPED=HERE.parents[1]/"pilot/scoped"

def read(name,pin):
    b=name.read_bytes()
    if hashlib.sha256(b).hexdigest()!=pin:raise ValueError(name.name)
    return b.decode()

def assemble(dest):
    read(SCOPED/"context.py","cf5f04d509b5be8643c4f0179284803baebbbc0721c6a2acbe0abf4a243057b2")
    sys.path.insert(0,str(SCOPED))
    import context
    if Path(context.__file__).resolve()!=SCOPED/"context.py":raise ValueError("context")
    with contextlib.redirect_stdout(io.StringIO()):
        context.assemble(dest)
    doc=json.loads(read(HERE.parent/"http_plan.json","e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"))
    leaf=(dest/"leaf.go").read_text()
    leaf=leaf.replace("trg32-link-[au]-[0-9]{2}","nv32h-0[1-8]-[12]").replace('"18181"','"8080"')
    leaf=leaf.replace("200 * time.Millisecond","250 * time.Millisecond").replace("130 * time.Millisecond","180 * time.Millisecond")
    leaf=leaf.replace("count    = 80","count    = 320").replace('role != "witness" &&', 'role == "client" &&')
    (dest/"leaf.go").write_bytes(leaf.encode())
    scoped=read(dest/"scoped.go","baffcca3b8826b7e7a783c1a02a5b77c30939cd500dbca0674da5f7da2f50f33")
    scoped=scoped[:scoped.index("func safeFrame")]
    for lib in ("bufio","fmt","net","sync"):
        scoped=scoped.replace('\t"'+lib+'"\n',"")
    scoped=scoped.replace("var openConns sync.Map\n","")
    scoped=scoped.replace("s.pos >= len(expected)","!transition(s.last,r)").replace("r.State != expected[s.pos] || ","")
    scoped+="\nvar arms=map[string]string{\n"
    for r in doc["positions"]:
        scoped+=' "'+r["id"]+'":"'+r["arm"]+'",\n'
    scoped+="}\nvar controls=map[string]bool{\n"
    for r in doc["positions"]:
        if r["stimulus"]=="control":scoped+=' "'+r["id"]+'":true,\n'
    scoped+="}\n"
    (dest/"scoped.go").write_bytes(scoped.encode())
    for name in ("web.go","web_test.go"):(dest/name).write_bytes((HERE/name).read_bytes())
    docker=(dest/"Dockerfile").read_text().replace("scoped_test.go leaf.go","scoped_test.go leaf.go web.go web_test.go").replace("/link","/http")
    (dest/"Dockerfile").write_bytes(docker.encode())
    digest=hashlib.sha256()
    for path in sorted(dest.rglob("*")):
        if path.is_file():
            digest.update((hashlib.sha256(path.read_bytes()).hexdigest()+"  "+path.relative_to(dest).as_posix()+"\n").encode())
    print(digest.hexdigest())
if __name__=="__main__":
    assemble(Path(sys.argv[1]))
