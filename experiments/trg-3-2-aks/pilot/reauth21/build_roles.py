"""C21-A and C22-B only. Start from the exact C19/20 input trees."""
import argparse, hashlib, importlib.util, os
from pathlib import Path
HERE=Path(__file__).resolve().parent
PARENT=HERE.parent/'recover19/app/build_roles.py'
CONTEXTS={'control':'a53feb6f763667e246d9af82024f4422c657a9978447865cc531a9b4c9c73f2a',
          'agent':'cfa9037342d830e11af24d6a657145ec31e84d3c11e0e32b2d8cb30eb1b3908f',
          'observer':'0b0313afad6d142ecd9162a916997f52872ae72fc783216ce690ef2120bc0d60'}
def read(p):
    if p.is_symlink():raise ValueError('symlink')
    return p.read_bytes().replace(b'\r\n',b'\n')
if hashlib.sha256(read(PARENT)).hexdigest()!='a5a671dde1a000428a990a2ebd36458938c8fdc24eb0a033cb88409d896bcee7':
    raise ValueError('parent')
spec=importlib.util.spec_from_file_location('recover19',PARENT)
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)

def scoped(s):
    for old,new in ((b'trg32-pilot-c-19',b'trg32-pilot-c-21'),(b'trg32-pilot-c-20',b'trg32-pilot-c-22'),
                    (b'-i19',b'-i21'),(b'-i20',b'-i22')):
        s=s.replace(old,new)
    return s

def contexts(work):
    for role,files in p.contexts(work):
        if p.sha(p.sums(files))!=CONTEXTS[role]:raise ValueError('parent context '+role)
        if role=='observer':
            old=files['observer.py']
            files['observer.py']=scoped(old)
            files['Dockerfile']=p.once(files['Dockerfile'],p.sha(old).encode(),p.sha(files['observer.py']).encode())
        else:
            for k in ('compile.sh',p.LAB+'scope_idle32.py'):
                files[k]=scoped(files[k])
            if role=='agent':
                for name in ('permit_agent.go','permit_agent_test.go'):
                    files[p.LAB+name]=scoped(files[p.LAB+name])
                for name in ('stage.py','wake.go','wake_test.go'):
                    files[p.LAB+'reauth21/'+name]=read(HERE/name)
                marker=b'  "$CLANG" --version'
                files['compile.sh']=p.once(files['compile.sh'],marker,b'  python3 -I -B "$lab/pilot/reauth21/stage.py"\n'
                                        b'  gofmt -w main.go wake.go wake_test.go\n'+marker)
            files['SHA256SUMS']=p.sums({k:v for k,v in files.items() if k not in ('Dockerfile','SHA256SUMS')})
        yield role,files

if __name__=='__main__':
    os.umask(0o077)
    cli=argparse.ArgumentParser()
    cli.add_argument('--root',type=Path,required=True)
    cli.add_argument('--out',type=Path,required=True)
    args=cli.parse_args()
    if not args.out.resolve().is_relative_to(HERE/'.local'):raise ValueError('private location')
    result=dict(contexts(args.root))
    args.out.mkdir(parents=True,exist_ok=False)
    for name,files in result.items():
        for k,b in files.items():
            dest=args.out/name/k
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as f:f.write(b)
        print(name,p.sha(p.sums(files)))
