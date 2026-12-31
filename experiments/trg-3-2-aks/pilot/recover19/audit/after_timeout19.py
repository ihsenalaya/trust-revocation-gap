"""Complete only the permission withdrawal for C19 after the hold Pod timed out."""
from pathlib import Path
import sys,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import close_idle as impl
from basis19 import change,need
LOG='948973347551a40d3472c7f3a8e6b754809e559ab06ee14ef3f37f9a1f4484c8'
ACCESS='9a71a40e330310e870b1754426acdf204dd7dd358c7bb989dfc3b7787e451bf4'
MARK='trg32-permit-cleared:trg32-pilot-c-19'
sha=lambda b:hashlib.sha256(b).hexdigest()

def patch(raw):
    need(sha(raw)==ACCESS,'access program')
    s=change(raw.decode(),'.status.containerStatuses[0].state.running!=null and',
        '''.status.phase=="Failed" and .spec.restartPolicy=="Never" and
 .status.containerStatuses[0].state.terminated.exitCode==143 and
 .status.containerStatuses[0].state.terminated.startedAt=="2026-12-31T17:10:20Z" and
 .status.containerStatuses[0].state.terminated.finishedAt=="2026-12-31T17:25:19Z" and''')
    return change(s,'''clear=$(sys exec "$run-retire" -c retire -- /trg-agent clear-permit "$uid" "$ns")
[[ $clear == trg32-permit-cleared ]]
live
echo "trg32-permit-cleared:$run"''','''# Separate verified prior clearance. No exec on a terminated container.
live''').encode()

def withdrawn(m,n,q,img,req,d):
    need(n==19,'scope')
    files=impl.retained(m,n,q,img,req,d)
    if scan:
        need(sha(files['inspect.sh'])=='8cda2d61b7da93d96b29abc1f720d62bae2c300df3c7643ca43a08f56ff87fce','inspect')
        # Run the identical read-only inventory probe again before withdrawing access.
        files['access.sh']=files['inspect.sh']
    else:
        files['access.sh']=patch(files['access.sh'])
    return files

if __name__=="__main__":
    root=Path(sys.argv[sys.argv.index('--directory')+1])
    need(root.name=='trg32-pilot-c-19-run' and sys.argv[sys.argv.index('--stage')+1]=='kept','scope')
    raw=(root/'closure-Quiesce-1798737769821.private').read_bytes()
    need(sha(raw)==LOG and raw.decode().splitlines().count(MARK)==1,'prior clearance')
    scan='--rescan' in sys.argv
    if scan:sys.argv.remove('--rescan')
    base=root/'reassembled'/'close-c19'
    first=base/'inventory19.json'
    second=base/'inventory19b.json'
    need(sha(first.read_bytes())=='c607327d8fedd24effa1877c141c471072d4a5dbcdc100f8fe9d81594efd0430','original audit')
    impl.adapter.retained=withdrawn
    original=impl.adapter.helper
    def select(n,loader):
        import json
        q=original(n,loader)
        if not scan:
            a,b=(json.loads(f.read_bytes()) for f in (first,second))
            need(a['audit_uid']!=b['audit_uid'] and b['hold']['phase']=='Failed','second observation')
            for k in ('run','retry','image','pod','boot','probe_sha256','archives_sha256','snapshot_manifest_sha256'):
                need(a[k]==b[k],k)
            need(a['hold']['uid']==b['hold']['uid'] and a['probe']['first']==b['probe']['first'],'pins changed')
            # Both retained, select the second, live audit for the native checks.
            read=q.prepare.__globals__['read']
            def select_audit(path,*args):
                return read(second if path==first else path,*args)
            q.prepare.__globals__['read']=select_audit
        return q
    impl.adapter.helper=select
    exec(compile("if True:\n"+impl.code().split("if __name__=='__main__':\n",1)[1],
                 'C19-access-after-timeout','exec'),vars(impl.adapter))
