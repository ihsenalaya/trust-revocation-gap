"""Sealed parents. Load only vetted sources from C14/C15, never private archives."""
from pathlib import Path
import hashlib,types,sys
HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/"idle32/audit"
PINS={
    "bound.py":"943676da559b48d333fae44299bfa2c785e1ada09aa52d195924e51e3d6fe87a",
    "close_idle.py":"b9df20c197cd7e1526724c4995ad1dd0275c588c1aa614784f2c819fbb7c5eb5",
    "CloseIdle.ps1":"c24f0acb4f00a465823880162387c032573b48976cc8f7b2760e15342a508af7",
    "replay_idle.py":"e52941aa40dcbfa4fa1b2d472ef28308816a12517bdd3a38afd65a00827d8fe0",
    "restore.py":"837280de0435766ce33bed5a2f2787deb91150e79262589036d7ae0d1c6a5c9d",
    "restore.sh":"6819d5e0b6a80fa75e67507b0a42dabe738abb64a7df1b46a3f1876b2e0ca199",
    "test_audit.py":"aff7677504953e1c95143200bb3ba1c3f6c1813717d243a24cb5b2d889778d6f",
    "test_close.ps1":"0dafff64e8029ddb0e6ac88d4ccbae831d3a5392ce50be637f2aeef0cfb24a00"}
ORIGINAL="sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b"
DIGEST="sha256:168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8"

def parent(name):
    p=BASE/name
    raw=p.read_bytes().replace(b'\r\n',b'\n')
    if p.is_symlink() or hashlib.sha256(raw).hexdigest()!=PINS[name]:raise ValueError("archive source")
    return raw.decode()

def change(s,a,b):
    if s.count(a)!=1:raise ValueError("source changed: "+a[:48])
    return s.replace(a,b)

def derive(name,s):
    obj=types.ModuleType("mixed16_"+name.replace(".","_"))
    obj.__file__=str(HERE/name)
    exec(compile(s,obj.__file__,"exec"),vars(obj))
    return obj

def script(name):
    return change(parent(name),"import bound as b","import basis16 as base\nb=base.bound").replace(
        "from bound import ","from basis16 import ")

def make():
    s=change(parent("bound.py"),ORIGINAL,DIGEST)
    s=change(s,"n in (14,15)","n in (16,17)")
    s=change(s,"idle32/v1","mixed16/v1")
    s=change(s,"renewal3-idle","renewal3-mixed16")
    s=change(s,"fresh-idle01","fresh-application")
    s=change(s,"import build_idle as b",'''import importlib.util
    path=HERE.parent/"launch/build_idle.py"
    for name,pin in (('build_idle.py','67c55b63d84dfe6afefee781ada462e8abb89a20073a759b489053b3b15bab74'),
                     ('transport_idle.py','19c45b7402e2740d4b7ec705b05474df66579b27a7885cc004c9f44de6f6223e')):
        p=path.parent/name
        need(not p.is_symlink() and sha(p.read_bytes().replace(b'\\r\\n',b'\\n'))==pin,'mixed launcher drift')
    spec=importlib.util.spec_from_file_location("mixed16_build",path)
    b=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    need(Path(b.parts.__globals__['__file__']).resolve()==path.parent/'transport_idle.py','transport scope')''')
    s=change(s,"    expected=c['images']['probe']","""    need(re.fullmatch(r'sha256:[0-9a-f]{64}',DIGEST),'new application digest')
    expected=c['images']['probe']""")
    return derive("bound.py",s)

bound=make()
old,one,need,sha,read=bound.old,bound.one,bound.need,bound.sha,bound.read
source,tag,suffix,P,S,EPS=bound.source,bound.tag,bound.suffix,bound.P,bound.S,bound.EPS
def activation(d):
    u=bound.loader()
    n=u.number(d)
    tag(n)
    return u,n
