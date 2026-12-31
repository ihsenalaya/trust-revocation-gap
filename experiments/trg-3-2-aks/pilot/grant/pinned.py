"""Fresh-4 reads the unchanged Fresh-3 probe, renderer and replay."""
import hashlib
from pathlib import Path
import sys
import types
HERE=Path(__file__).resolve().parent
OLD=HERE.parent/'cooperate'
PIN={
    'context.py':'ea6b4149e83bff2ca5a92eb456634df33c5e689cba85cec3491d55a5ec65d787',
    'cooperate.go':'2d1fdcb69ed6c74c86f3b603f8f2f606489c0c0710224cacd52a5e2b4646c7c0',
    'cooperate_test.go':'56684a00e71006b156783a74a5db360ac9bc440c086b962cd2419529a69308a7',
    'render.py':'183c5f9aaaff03da49c8c27254a81be39d9e2200d87e3e714481e70b95522a6b',
    'replay.py':'8d3c76168ca2fa1b3a7b2e0b22efc7582828913b4c53c90397e513feaddf3e17'
}
sha=lambda b:hashlib.sha256(b).hexdigest()
def get(path,pin):
    b=path.read_bytes().replace(b'\r\n',b'\n')
    if sha(b)!=pin:raise ValueError(path.name+' changed')
    return b.decode()
def text(name):
    return get(OLD/name,PIN[name])
def parent(name,body=None):
    m=types.ModuleType('fresh3')
    m.__file__=str(OLD/name)
    if body is None:body=text(name)
    if name!='context.py':
        m.C=C
        body=one(body,'\nimport context as C\n','\n')
    saved=sys.path.copy()
    try:exec(compile(body,m.__file__,'exec'),m.__dict__)
    finally:sys.path[:]=saved
    return m
C=parent('context.py')
one=C.one
need=C.d.need
