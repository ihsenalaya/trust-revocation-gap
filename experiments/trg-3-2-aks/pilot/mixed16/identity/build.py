"""Frozen C14/C15 build, with two distinct names only. No change to retry logic."""
from pathlib import Path
import argparse,hashlib,os,sys,types
HERE=Path(__file__).resolve().parent
P=HERE.parents[1]
PARENT='851493c875b36ab7531136fbc45eee34e7ddc5110edd710c8e405de848afbe62'
def renamed(raw):
    for old,new in (('trg32-pilot-c-14','trg32-pilot-c-16'),('trg32-pilot-c-15','trg32-pilot-c-17'),
                    ('-i14','-i16'),('-i15','-i17')):
        raw=raw.replace(old.encode(),new.encode())
    return raw

src=P/'idle32/identity/build.py'
parent=src.read_bytes().replace(b'\r\n',b'\n')
if hashlib.sha256(parent).hexdigest()!=PARENT:raise ValueError('parent build drift')
base=types.ModuleType('idle32_build')
base.__file__=str(src)
exec(compile(parent,str(src),'exec'),vars(base))
sha,sums,need=base.sha,base.sums,base.need

def contexts(work):
    for role,rows in base.contexts(work):
        if role=='observer':
            old=rows['observer.py']
            rows['observer.py']=renamed(old)
            rows['Dockerfile']=base.once(rows['Dockerfile'],sha(old).encode(),sha(rows['observer.py']).encode())
        else:
            key='src/trg-3-2-aks/pilot/scope_idle32.py'
            need(rows[key]==parent,'scope source drift')
            rows[key]=renamed(rows[key])
            prefix='src/trg-3-2-aks/pilot/'
            basefile='permit_guard' if role=='control' else 'permit_agent'
            for name in ('permit.py',basefile+'.go',basefile+'_test.go'):
                rows[prefix+name]=(HERE/name).read_bytes().replace(b'\r\n',b'\n')
            marker=b'python3 -I -B "$here/../pilot/scope_idle32.py" control' if role=='control' else b'python3 -I -B "$lab/pilot/scope_idle32.py" agent'
            after=marker+(br'\n' if role=='control' else b'\n  ')+marker.replace(b'scope_idle32.py',b'permit.py')
            rows['compile.sh']=base.once(renamed(rows['compile.sh']),marker,after)
            rows['SHA256SUMS']=sums({k:v for k,v in rows.items() if k not in ('Dockerfile','SHA256SUMS')})
        yield role,rows

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',required=True,type=Path)
    parser.add_argument('--out',required=True,type=Path)
    a=parser.parse_args()
    files=dict(contexts(a.root))
    need(a.out.resolve().is_relative_to(HERE/'.local'),'private context location')
    a.out.mkdir(mode=0o700,parents=True,exist_ok=False)
    for k,rows in files.items():
        for name,b in rows.items():
            f=a.out/k/name
            f.parent.mkdir(parents=True,exist_ok=True)
            with f.open('xb') as out:out.write(b)
        print(k,sha(sums(rows)))

