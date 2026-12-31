"""Verify the build overlays offline with temporary sources and no kube or Azure calls."""
from pathlib import Path
import os,subprocess,sys,tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build
from build import need


def check(role,rows):
    if role=='observer':
        ns={}
        src=rows['observer.py'].decode()
        exec(src[src.index('def resource'):src.index('def project')],ns)
        for k in (14,15):
            need(ns['resource']({'run':'trg32-pilot-c-'+str(k)},'decision')==
                 ('trg31-protected','configmaps','trg31-decision-i'+str(k)),'observer role')
        try:ns['resource']({'run':'trg32-pilot-c-09'},'decision')
        except KeyError:return
        raise AssertionError('old journal accepted')
    need(rows['SHA256SUMS']==build.sums({k:v for k,v in rows.items() if k not in ('Dockerfile','SHA256SUMS')}),'manifest')
    with tempfile.TemporaryDirectory(dir=HERE/'.local') as tmp:
        d=Path(tmp)
        stage=d/'scope_idle32.py'
        stage.write_bytes(rows['src/trg-3-2-aks/pilot/scope_idle32.py'])
        (d/('.private-stage' if role=='control' else 'guard.c')).touch()
        for name,data in rows.items():
            f=Path(name).name
            if not f.endswith('.go'):continue
            if role=='control':
                if '/admission/' in name:
                    f='cmd/trg32/'+f
                elif f=='trg31.go' or f=='artifacttrustassessment_controller.go' and '/prepared/' in name:
                    f='internal/controller/'+f
                else:continue
            elif f in ('agent3.go','agent3_test.go'):f='pilot32renew3'+f[6:]
            if any(k.encode() in data for k in build.NAMES):
                p=d/f
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(data)
        subprocess.run([sys.executable,'-I','-B',str(stage),role],cwd=d,check=True)
        for f in d.rglob('*.go'):
            subprocess.run(['gofmt',str(f)],check=True,stdout=subprocess.DEVNULL)
        for journal in (14,15,2):
            env=dict(os.environ,GOENV='off',GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',
                     TRG32_JOURNAL_NAME='trg32-pilot-c-%02d'%journal)
            cwd=(d/'internal/controller' if role=='control' else d)
            r=subprocess.run(['go','test','-count=1','scope_idle32.go','scope_idle32_test.go'],
                env=env,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            need(r.returncode==0 if journal!=2 else r.returncode!=0 and b'unbound journal' in r.stdout,'journal test')


if __name__=='__main__':
    (HERE/'.local').mkdir(exist_ok=True)
    for k,rows in build.contexts(Path(sys.argv[1])):
        check(k,rows)
        print(k,'ok',build.sha(build.sums(rows)))

