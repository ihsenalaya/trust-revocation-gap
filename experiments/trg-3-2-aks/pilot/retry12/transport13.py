"""Same pinned standard-library transport as C12. The C09 scope is not the C13 run."""
from pathlib import Path
import hashlib,types

def parts(n):
    if n!=13: raise ValueError('C13 only')
    path=Path(__file__).resolve().parents[1]/'direct/parts.py'
    body=path.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(body).hexdigest()!='adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a':
        raise ValueError('reader pin')
    source=body.decode().replace("r['name']==RUN+'-archive-'","r['name']=='trg32-pilot-c-13-archive-'")
    source=source.replace('trg32-pilot-c-02','trg32-pilot-c-09')
    module=types.ModuleType('transport13_parts')
    exec(compile(source,'pilot parts','exec'),module.__dict__)
    return module
