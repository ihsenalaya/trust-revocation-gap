"""Read-only checks on real signed predecessor data and disposable in-memory template fixtures."""
import argparse, hashlib, json, subprocess, sys
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT/'identity'),str(ROOT/'launch')]
import pins18 as pins
import identity as z
import build_idle as b

def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('mutant accepted')


def trial(work, syntax):
    copies={k:[pins.HISTORY[k][0]]*2 for k in (16,17)}
    reject(lambda:z.basis(work,17,copies))
    for k in (16,17,19):
        reject(lambda k=k:b.scope(k))
        reject(lambda k=k:b.parts(k))
    scripts=b.scripts(work,18)
    assert b.parts(18).RUN==b.tag(18)
    assert b.sha(b.plan(work,18))==pins.PLAN
    assert b.plan(work,18)==z.plan(18)
    ps=scripts['Steps18.ps1']
    assert ps.count(pins.PLAN.encode())==2 and b"/'resume18'/'launch'" in ps
    drive=scripts['drive.sh']
    assert drive.count(b'issue revoked')==2 and drive.count(b'issue trusted')==1 and b'duration_s:216' in drive
    assert all(t in drive for t in (b'sleep_until 8\n',b'sleep_until 146\n',b'trg31-probes-i18'))
    for src in scripts.values():
        assert not any((k+str(n)).encode() in src for k in ('-i','trg32-pilot-c-') for n in (16,17))
    if syntax:
        cmd=['bash','-n'] if sys.platform!='win32' else ['wsl.exe','-d','Ubuntu-22.04','--exec','bash','-n']
        for k,src in (scripts|{v:z.source(v) for v in ('scope.sh','reserve.sh')}).items():
            if k.endswith('.sh'):subprocess.run(cmd,input=src,check=True)
        subprocess.run(['pwsh','-NoProfile','-NonInteractive','-Command',
                       '$ErrorActionPreference="Stop";[void][scriptblock]::Create([Console]::In.ReadToEnd())'],input=ps,check=True)
        f=pins.read('launch/test_idle.py')
        env={}
        exec(f[f.index('def jq_guards'):f.index('text=b.source')],{'b':b,'sys':sys},env)
        env['jq_guards'](work,18,scripts['attach.sh'].decode())

    f=pins.read('identity/test_identity.py')
    f=f[f.index('def fixture('):f.index("if __name__")]
    f=pins.change(f,'z.basis(work,16)','z.basis(work,n,copies)')
    f=pins.change(f,'z.sha(k.encode())',"pins.IMAGES['controller' if k=='control' else k]")
    env=dict(z=z,copies=copies,pins=pins,json=json,need=z.need,deepcopy=z.deepcopy)
    exec(f,env)
    env['exercise'](work,18)
    docs=z.generate(*env['fixture'](work,18))
    d=work/(b.tag(18)+'-run')
    raw0=b.raw
    def raw(path):
        return docs[path.name] if path.parent==d else raw0(path)
    with patch.object(b,'raw',raw),patch.object(b,'read',lambda f:json.loads(raw(f))):
        docs.update(b.bound(d))
        assert b.preflight(d)==b.sha(docs['prefix.json'])
        for name in ('scope.sh','drive.sh','plan.py','stage.json','Steps18.ps1','basis.json'):
            with patch.dict(docs,{name:docs[name]+b' '}):
                reject(lambda:b.preflight(d))
    print('C18 templates and reserved data checks OK')


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('work',type=Path)
    cli.add_argument('--syntax',action='store_true')
    a=cli.parse_args()
    trial(a.work,a.syntax)
