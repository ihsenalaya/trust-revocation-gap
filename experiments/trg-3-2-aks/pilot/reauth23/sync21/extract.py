"""Isolate the production critical section from Kubernetes discovery and packet attachment."""
import hashlib
from pathlib import Path
import shutil
import sys
HERE = Path(__file__).resolve().parent
T = Path(sys.argv[1])
src = T/'agent/agent32'
dst = T/'image'
sys.path[:0] = [str(HERE.parent),str(HERE.parents[1]/'recover19/app')]
import build
import gate

def part(file, start, end='\n}'):
    text = (src/file).read_text()
    if text.count(start) != 1:
        raise ValueError(start)
    i = text.index(start)
    return text[i:text.index(end,i)+len(end)]+'\n'

# No alternate branches or validation-only signing paths in the deployed TRG agent.
# The separate test executable has no cluster client, pin loading, or packet attachment.
source = (HERE/'writer.go').read_text() + '\n'.join([
    part('policy.go','type lease struct {'),part('policy.go','func now('),
    part('policy.go','func mono()', 'unix.CLOCK_BOOTTIME) }'),
    part('policy.go','func (l lease) deny()', 'return l }'),
    part('main.go','func (s *service) apply('),
    part('kernel.go','func (q *pins) replace('),
    part('agent32.go','func (s *service) stopGrant('),
    part('permit_agent.go','func write23(')])
(T/'driver/writer.go').write_text(source)
files = build.files()
for name in ('operations.py','probe.py'):
    content = gate.apply(name,files[name].decode()).encode()
    compile(content,name,'exec')
    if name=='operations.py':
        (dst/name).write_bytes(content)
        if hashlib.sha256(content).hexdigest()!='40463c5bf28b8f5aff2732b3cf4d3d6bec5457cbcf76ae8e99b211b20c0f00ef':
            raise ValueError('reader drift')
for name in ('reader.py','Dockerfile'):
    shutil.copyfile(HERE/name,dst/name)
