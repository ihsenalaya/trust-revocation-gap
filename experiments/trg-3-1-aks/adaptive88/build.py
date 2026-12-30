#!/usr/bin/env python3
"""Build the exact HG operator and/or the isolated Adaptive88 variant in fresh trees."""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent
root = here.parent
parent = '19d3b7bb60a951c29bf20e89963715da3588b602'
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def source(path, expected):
    p = root/path
    if sha(p) != expected:
        raise ValueError(path)
    return p

def run(*a, **kw):
    return sp.run(a, check=True, **kw)

def build(work, variant):
    os.environ.update(GIT_CEILING_DIRECTORIES=str(work), GOWORK='off', GOTOOLCHAIN='local',
                      CGO_ENABLED='0', GOOS='linux', GOARCH='amd64', GOAMD64='v1',
                      GOENV='off', GOMAXPROCS='2', GOMEMLIMIT='1900MiB',
                      USE_EXISTING_CLUSTER='false', KUBECONFIG='/dev/null')
    for k in ('KUBERNETES_SERVICE_HOST', 'KUBERNETES_SERVICE_PORT', 'TRG31_PLAN'):
        os.environ.pop(k,None)
    mod = importlib.util.spec_from_file_location('fetch',
        source('p5q/fetch.py','83522e19efc337593b7f90501a4cdb4ce4b0c16fa1b4d8e91b836d6c1cce9962'))
    f = importlib.util.module_from_spec(mod)
    sys.modules['fetch'] = f
    mod.loader.exec_module(f)
    remote = f.fetch
    def load(item):
        path, pin = item
        p = sp.run(['git','-C',str(root),'cat-file','blob',parent+':'+path],
                   capture_output=True, env={**os.environ,'GIT_NO_LAZY_FETCH':'1','GIT_CEILING_DIRECTORIES':''})
        if p.returncode:
            return remote(item)
        if hashlib.sha256(p.stdout).hexdigest()!=pin:
            raise ValueError(path)
        return path,p.stdout
    f.fetch=load
    os.chdir(work)
    if sp.check_output(['go','env','GOVERSION']).strip()!=b'go1.27.5':
        raise ValueError('Go 1.27.5 required')
    sys.argv=['fetch.py',parent]
    f.main()
    os.chdir('operator')
    run('sha256sum','-c','--quiet','../operator-inputs.sha256')
    src=source('hc/extend.py','d55e93d0eed16f614b571c0520cdc6668499f1b8bea6f46028b2fa0b4a138ee7')
    multi=root/'multitrust'
    run('sha256sum','-c','--quiet',str(here/'multitrust.sha256'),cwd=multi)
    body=src.read_text().replace('m=Path("/multi")','m=Path('+repr(str(multi))+')')
    exec(compile(body,src,'exec'),{})
    if variant:
        run('git','apply','--unidiff-zero','--check',str(here/'adaptive88.patch'))
        run('git','apply','--unidiff-zero',str(here/'adaptive88.patch'))
        for p in (here/'tests').glob('*.go'):
            shutil.copyfile(p,'internal/'+p.stem.split('_')[0]+'/adaptive88_test.go')
    run('go','mod','edit','-require=github.com/evanphx/json-patch@v4.12.0+incompatible')
    flags=['-mod=readonly','-buildvcs=false','-trimpath']
    run('go','test',*flags,'-count=1','./internal/trgtrace','./internal/fleet')
    run('go','test',*flags,'-count=1','-run','^Test(HCRank|Adaptive88|MultiSignedAudit|MultiGetBudget|MultiKubeBudget|AuditWithheld)','./internal/controller')
    if variant:
        run('go','test',*flags,'-count=1','-v','-run','^TestAdaptive88','./internal/fleet')
    run('go','build',*flags,'-ldflags=-s -w -buildid=','-o','../trg-p5','./cmd')
    digest=sha(work/'trg-p5')
    print('Adaptive88' if variant else 'HG',digest,flush=True)
    if not variant and digest!='2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7':
        raise ValueError('HG binary differs')
    if variant and digest!='9d7301d28c171b7e59e7a93b31eac335ea7c9a5110995f68a89fea1876760715':
        raise ValueError('Adaptive88 binary differs')
    if variant and os.environ.get('OUTPUT'):
        with (work/'trg-p5').open('rb') as f, Path(os.environ['OUTPUT']).open('xb') as out:
            shutil.copyfileobj(f,out)

if __name__=='__main__':
    mode=sys.argv[1:] or ['native','variant']
    for label in mode:
        if label not in ('native','variant'):
            raise ValueError('invalid mode')
        with tempfile.TemporaryDirectory(dir=here,prefix='.build-') as tmp:
            try: build(Path(tmp),label=='variant')
            finally: os.chdir(here)
