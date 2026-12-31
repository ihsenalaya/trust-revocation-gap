"""Offline static contract and regression checks. Never contacts a target."""
from uuid import UUID
import argparse,sys,subprocess,re,pathlib
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build_live as l
def run(work):
    import transport as module
    ok=0
    for n in (11,12):
        scripts=l.scripts(work,n,251)
        for k,b in scripts.items():
            s=b.decode()
            if k.endswith('.sh'):
                proc=subprocess.run(['bash','-n'],input=b,capture_output=True)
                if proc.returncode:raise ValueError((k,proc.stderr.decode()[:160]))
                for cmd in re.findall(r"^\s*[^\n]*?\bjq\s[^\n']*'([^']*)'",s,re.MULTILINE):
                    if not cmd.strip() or 'jq ' in cmd:continue
                    vars=set(re.findall(r'\$([A-Za-z][A-Za-z_0-9]*)',cmd))
                    args=[x for var in vars for x in ('--arg',var,'x')]
                    child=subprocess.run(['jq',*args,cmd],input=b'',capture_output=True)
                    if child.returncode==3: raise ValueError((k,cmd[:42],child.stderr.decode()[:150]))
                    ok+=1
        drv=scripts['drive.sh'].decode()
        assert 'duration_s:216' in drv and 'sleep_until 146' in drv
        assert drv.count('issue revoked')==2 and drv.count('issue trusted')==1
        assert l.tag(n)+'-archive-' in scripts['capture.sh'].decode() and l.tag(n)+'-archive-' in scripts['read-part.sh'].decode()
        assert f'parts({n})' in scripts[f'Steps{n}.ps1'].decode()
        assert l.tag(n) in scripts['attach.sh'].decode()
        assert scripts['start.sh'].decode().count('activate controller\n')==1
        assert scripts['start.sh'].decode().count('stage=activated\n')==1
        for p in (l.parts(n),module.parts(n)):
            body=dict(kind='trg32-private-tgz',name=l.tag(n)+'-archive-0',namespace='trg31-system',
                uid=str(UUID(int=1)),sha256='c'*64,index=0,parts=1)
            assert p.records(l.packed(body))==[body]
            try:p.records(l.packed(dict(body,name=l.tag(n-2)+'-archive-0')))
            except ValueError:pass
            else:raise ValueError('reused transport identity')
    print('Both launchers rendered. jq syntax checks',ok)
if __name__=='__main__':run(pathlib.Path(sys.argv[1]))
