"""C19/C20. C18 logic with the exact two new names only."""
import argparse, hashlib, importlib.util, os, sys
from pathlib import Path
HERE=Path(__file__).resolve().parents[2]/'mixed16/coherence'
LAB='src/trg-3-2-aks/pilot/'
PINS={'control':'2f65d221e5723e869e05654f6791d94d8aa14665b5fe9aee944ac2e2e90ceea8',
      'agent':'3e348849ea33347da3dcb8bc7ed797cc3d9c16aec8cc359bb3ec31ec1a36528b',
      'observer':'2edbfd779fc5550fa33fc3107df8fd5bb89a1cc03c20bef8d4dde5127cff582a'}


def once(text,key,new):
    if text.count(key)!=1: raise ValueError('source drift: '+str(key)[:45])
    return text.replace(key,new)


def sha(raw):return hashlib.sha256(raw).hexdigest()


def sums(files):
    return ''.join(f'{sha(v)}  {k}\n' for k,v in sorted(files.items())).encode('ascii')


def scope(src):
    for k,j in ((16,19),(17,20)):
        src=src.replace(('trg32-pilot-c-'+str(k)).encode(),('trg32-pilot-c-'+str(j)).encode())
        src=src.replace(('-i'+str(k)).encode(),('-i'+str(j)).encode())
    return src


def contexts(work):
    src=HERE.parent/'identity/build.py'
    spec=importlib.util.spec_from_file_location('fresh16',src)
    base=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    for role,files in base.contexts(work):
        if sha(sums(files))!=PINS[role]:raise ValueError('Fresh16 context drift '+role)
        if role=='observer':
            old=files['observer.py']
            files['observer.py']=once(old,b"'trg32-pilot-c-16':'trg31-decision-i16','trg32-pilot-c-17':'trg31-decision-i17'",
                                     b"'trg32-pilot-c-19':'trg31-decision-i19','trg32-pilot-c-20':'trg31-decision-i20'")
            files['Dockerfile']=once(files['Dockerfile'],sha(old).encode(),sha(files['observer.py']).encode())
        else:
            files[LAB+'scope_idle32.py']=scope(files[LAB+'scope_idle32.py'])
            code=once(files['compile.sh'],b'export TRG32_JOURNAL_NAME=trg32-pilot-c-16',b'export TRG32_JOURNAL_NAME=trg32-pilot-c-19')
            if role=='agent':
                files[LAB+'permit_agent.go']=once(files[LAB+'permit_agent.go'],
                    b'(run != "trg32-pilot-c-16" && run != "trg32-pilot-c-17")',b'(run != "trg32-pilot-c-19" && run != "trg32-pilot-c-20")')
                files[LAB+'permit_agent_test.go']=once(files[LAB+'permit_agent_test.go'],
                    b'run := "trg32-pilot-c-16"',b'run := "trg32-pilot-c-19"')
                for file in ('stage.py','coherent.go','coherent_test.go'):
                    files[LAB+'coherence/'+file]=(HERE/file).read_bytes().replace(b'\r\n',b'\n')
                marker=b'  "$CLANG" --version'
                code=once(code,marker,b'  python3 -I -B "$lab/pilot/coherence/stage.py"\n'
                                      b'  gofmt -w pilot32pending.go pilot32renew.go agent32.go coherent*.go\n'+marker)
            files['compile.sh']=code
            files['SHA256SUMS']=sums({k:v for k,v in files.items() if k not in ('Dockerfile','SHA256SUMS')})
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
        print(name,sha(sums(files)))
