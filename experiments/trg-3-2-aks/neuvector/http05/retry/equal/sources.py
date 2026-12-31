"""H5M. Equal-image extension, from the frozen HTTP05 and H5R sources."""
from pathlib import Path
import hashlib,sys,types
HERE=Path(__file__).resolve().parent
BASE=HERE.parent
PINS={
    "contexts.py":"8de4fbd76ff9e7ec91846ebe651bd394a42fca572054b27554b76fd4f9ebe149",
    "make.py":"e93be93cbca68a569dd89cda4636fddede872fed08f46f2d24c26db2b8dbac11",
    "launch.py":"6a313a8b2739d9a3965fbb7180c0fa69daf84ee8d0d0f336b7a4fd19f829d5b5",
    "check.py":"4e2d29a70ae006c0cea91f8a6a3a1842a9ee53e5099fa9e8a0181f6c3e942da2"}
sha=lambda b:hashlib.sha256(b).hexdigest()
def need(x,name):
    if not x:raise ValueError(name)
def source(name):
    p=BASE/name
    data=p.read_bytes().replace(b'\r\n',b'\n')
    need(not p.is_symlink() and sha(data)==PINS[name],"parent_source")
    return data.decode().replace("h5r","h5m").replace("H5R","H5M").replace("HTTP05R","HTTP05M")

def derive(name,code,**kw):
    m=types.ModuleType("h5m_"+name.split(".")[0])
    m.__file__=str(BASE/name)
    vars(m).update(kw)
    exec(compile(code,m.__file__,"exec"),vars(m))
    return m

# Only the accepted run names and their pinned plan change in the two binaries.
C=derive("contexts.py",source("contexts.py").replace('"nv32h-01-1-h5mq"','"nv32h-01-1-h5r","nv32h-01-1-h5mq"'))
M=derive("make.py",source("make.py").replace("import contexts as C",""),C=C)
H,E=C.B,M.E
