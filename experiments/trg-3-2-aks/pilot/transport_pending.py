"""Preserve original journal scope while isolating the new on-cluster fragments."""
from pathlib import Path
import argparse,hashlib,types
HERE=Path(__file__).resolve().parent/'direct'
PINS={'capture.sh':'730eb735365f82ce7116f4dab083e57e6ba1de412d4bdcc3a96abf006d84cac7',
      'read-part.sh':'76d3ed42d048e466a986e2b46e0e701b1387f1dc0f7ae882c0452d8d94e651ad',
      'parts.py':'adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a'}
def source(name):
    raw=(HERE/name).read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(raw).hexdigest()!=PINS[name]:raise ValueError('parent')
    return raw.decode()

def once(s,a,b):
    if s.count(a)!=1:raise ValueError(a)
    return s.replace(a,b)

def make(i):
    if i not in (6,7):raise ValueError('attempt')
    name='trg32-pilot-c-%02d'%i
    def rename(s):
        return once(s,'name=$run-archive-',f'name={name}-archive-')
    capture=rename(source('capture.sh'))
    read=once(rename(source('read-part.sh')),'--arg run "$run" --argjson index',f'--arg run "{name}" --argjson index')
    src=once(source('parts.py'),"r['name']==RUN+'-archive-'",f"r['name']=='{name}-archive-'")
    m=types.ModuleType('transport')
    exec(compile(src,'pending_parts.py','exec'),m.__dict__)
    return capture,read,m

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('stage',choices=('prepare','assemble'))
    p.add_argument('attempt',type=int)
    p.add_argument('path',type=Path)
    opt=p.parse_args()
    capture,read,m=make(opt.attempt)
    if opt.stage=='prepare':
        for name,body in [('capture.sh',capture),('read-part.sh',read)]:
            with (opt.path/name).open('xb') as f:f.write(body.encode())
    else:
        print(m.process(opt.path/'parts',opt.path/'reassembled'))
