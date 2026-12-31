"""Assemble a fresh-2 build directory from an authenticated fresh-1 tree."""
import contextlib
import hashlib
import io
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import diagnose as d

def seal(root):
    h=hashlib.sha256()
    for name in sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()):
        h.update((hashlib.sha256((root/name).read_bytes()).hexdigest()+"  "+name+"\n").encode())
    return h.hexdigest()

def assemble(root):
    for name in d.PINS:d.pinned(name)
    m=d.parent("context.py")
    with contextlib.redirect_stdout(io.StringIO()):
        m.assemble(root)
    d.need(seal(root)=="60b2dece3d45704930aefc16b6f1b2f5c4876cda2d6371716d1f5bc3f6c57fb3","fresh-1 context")
    file=root/"leaf.go"
    file.write_bytes(m.one(file.read_text(),"trg32-fresh-[au]-[0-9]{2}","trg32-fresh-[au]-02").encode())
    file=root/"scoped.go"
    source=file.read_text()
    a=source.index("\t\t\tvar h *stream")
    b=source.index("\t\t}()",a)
    file.write_bytes((source[:a]+'''			if mode == "keep" {
				continuous2(base+"_keep", ip, id, t)
				return
			}
			for n := 0; n < count; n++ {
				send(base+"_new", ip, id, n, t+int64(n)*period, nil)
			}
'''+source[b:]).encode())
    file=root/"Dockerfile"
    file.write_bytes(m.one(file.read_text(),"admit_test.go ./",
        "admit_test.go frames_test.go continuous.go continuous_test.go ./").encode())
    (root/"frames_test.go").write_bytes(d.pinned("frames_test.go").encode())
    for name in ("continuous.go","continuous_test.go"):
        (root/name).write_bytes((HERE/name).read_bytes().replace(b"\r\n",b"\n"))
    print(seal(root))

if __name__=="__main__":
    assemble(Path(sys.argv[1]))
