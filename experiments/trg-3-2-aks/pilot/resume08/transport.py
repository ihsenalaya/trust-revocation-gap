"""C08 private transport. Reuse the sealed archive format and change only fragment names."""
import argparse
import hashlib
from pathlib import Path
import types
PILOT=Path(__file__).resolve().parents[1]
def make(i=8):
    if i!=8:raise ValueError("wrong attempt")
    template=PILOT/'transport_pending.py'
    raw=template.read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(raw).hexdigest()!='7e47afaeb0ec1b17501aa87ec5ea5f1e1c3aace6ba35b42c522c91cf54f451c0':
        raise ValueError("transport template")
    module=types.ModuleType('c08_transport')
    module.__file__=str(template)
    exec(compile(raw.replace(b'i not in (6,7)',b'i!=8'),str(template),'exec'),module.__dict__)
    return module.make(8)

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('stage',choices=['prepare','assemble'])
    cli.add_argument('attempt',type=int,choices=[8])
    cli.add_argument('path',type=Path)
    opt=cli.parse_args()
    capture,part,m=make(opt.attempt)
    if opt.stage=='prepare':
        for name,value in [('capture.sh',capture),('read-part.sh',part)]:
            with (opt.path/name).open('xb') as f:f.write(value.encode())
    else:
        print(m.process(opt.path/'parts',opt.path/'reassembled'))
