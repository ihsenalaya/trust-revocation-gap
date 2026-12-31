"""Complete only the permission withdrawal for C17 after the hold Pod timed out."""
from pathlib import Path
import sys,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import close_idle as impl
from basis16 import change,need
LOG='3a1261da3faf737ca247c332ba816b7b88537f806ac5fc6763c2284a99423061'
ACCESS='01fee6e5357ad08685dba016d54ed58a3d8b5effaaef4935690fa7365a564da3'
MARK='trg32-permit-cleared:trg32-pilot-c-17'
sha=lambda b:hashlib.sha256(b).hexdigest()

def patch(raw):
    need(sha(raw)==ACCESS,'access program')
    s=change(raw.decode(),'.status.containerStatuses[0].state.running!=null and',
        '''.status.phase=="Failed" and .spec.restartPolicy=="Never" and
 .status.containerStatuses[0].state.terminated.exitCode==143 and
 .status.containerStatuses[0].state.terminated.startedAt=="2026-12-31T15:46:53Z" and
 .status.containerStatuses[0].state.terminated.finishedAt=="2026-12-31T16:01:51Z" and''')
    return change(s,'''clear=$(sys exec "$run-retire" -c retire -- /trg-agent clear-permit "$uid" "$ns")
[[ $clear == trg32-permit-cleared ]]
live
echo "trg32-permit-cleared:$run"''','''# Separate verified prior clearance. No exec on a terminated container.
live''').encode()

def withdrawn(m,n,q,img,req,d):
    need(n==17,'scope')
    files=impl.retained(m,n,q,img,req,d)
    if scan:
        need(sha(files['inspect.sh'])=='aa1b5815f1b78f63b34776b081c16749d175eb79271a8f3efa5b8d44b2a2d60a','inspect')
        # Run the identical read-only inventory probe again before withdrawing access.
        files['access.sh']=files['inspect.sh']
    else:
        files['access.sh']=patch(files['access.sh'])
    return files

if __name__=="__main__":
    root=Path(sys.argv[sys.argv.index('--directory')+1])
    need(root.name=='trg32-pilot-c-17-run' and sys.argv[sys.argv.index('--stage')+1]=='kept','scope')
    raw=(root/'closure-Quiesce-1798732694934.private').read_bytes()
    need(sha(raw)==LOG and raw.decode().splitlines().count(MARK)==1,'prior clearance')
    scan='--rescan' in sys.argv
    if scan:sys.argv.remove('--rescan')
    base=root/'reassembled'/'close-c17'
    first=base/'inventory17.json'
    second=base/'inventory17b.json'
    need(sha(first.read_bytes())=='20b280b6dfa9bf27440a5d4235445dae393c4265a1b8e188036daf45b5a88f95','original audit')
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
                 'C17-access-after-timeout','exec'),vars(impl.adapter))
