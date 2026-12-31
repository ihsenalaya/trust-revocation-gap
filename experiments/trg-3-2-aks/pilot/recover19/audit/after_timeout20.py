"""Complete only the permission withdrawal for C20 after the hold Pod timed out."""
from pathlib import Path
import sys,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import close_idle as impl
from basis19 import change,need
LOG='38b5bd12a4a7710e191f83bd4864f44200ae88c420f1ec83092582830cfb9fcf'
ACCESS='e5abcb6c81692c70b349e66d67485eb0d74feed7a85766ce02288b5015247ac1'
MARK='trg32-permit-cleared:trg32-pilot-c-20'
sha=lambda b:hashlib.sha256(b).hexdigest()

def patch(raw):
    need(sha(raw)==ACCESS,'access program')
    s=change(raw.decode(),'.status.containerStatuses[0].state.running!=null and',
        '''.status.phase=="Failed" and .spec.restartPolicy=="Never" and
 .status.containerStatuses[0].state.terminated.exitCode==143 and
 .status.containerStatuses[0].state.terminated.startedAt=="2026-12-31T17:34:07Z" and
 .status.containerStatuses[0].state.terminated.finishedAt=="2026-12-31T17:49:06Z" and''')
    return change(s,'''clear=$(sys exec "$run-retire" -c retire -- /trg-agent clear-permit "$uid" "$ns")
[[ $clear == trg32-permit-cleared ]]
live
echo "trg32-permit-cleared:$run"''','''# Separate verified prior clearance. No exec on a terminated container.
live''').encode()

def withdrawn(m,n,q,img,req,d):
    need(n==20,'scope')
    files=impl.retained(m,n,q,img,req,d)
    files['access.sh']=patch(files['access.sh'])
    return files

if __name__=="__main__":
    root=Path(sys.argv[sys.argv.index('--directory')+1])
    need(root.name=='trg32-pilot-c-20-run' and sys.argv[sys.argv.index('--stage')+1]=='kept','scope')
    raw=(root/'permit-recovery-01.private').read_bytes()
    need(sha(raw)==LOG and raw.decode().splitlines().count(MARK)==1,'prior clearance')
    import json
    first=root/'reassembled'/'close-c20'/'inventory20.json'
    need(sha(first.read_bytes())=='5476b21764a77a6667eca720eb0d56e3ec51d5f56e1d9ebee8a4af5b918a630d' and json.loads(first.read_bytes())['hold']['phase']=='Failed','prior inventory')
    impl.adapter.retained=withdrawn
    exec(compile("if True:\n"+impl.code().split("if __name__=='__main__':\n",1)[1],
                 'C20-access-after-timeout','exec'),vars(impl.adapter))
