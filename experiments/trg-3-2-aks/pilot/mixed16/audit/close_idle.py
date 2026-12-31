"""C16 and C17 only, retaining the prior four or five immutable scopes."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis16 as base
from basis16 import change,need

def code():
    s=change(base.script('close_idle.py'),'renewal3-idle','renewal3-mixed16')
    s=change(s,"    return {'target':old.A,'target-b':old.B,**({'target-i14':tag(14)} if n==15 else {})}",
        """    tag(n)
    return {'target':old.A,'target-b':old.B,
            **{'target-i'+str(x):'trg32-pilot-c-'+str(x) for x in range(14,n)}}""")
    return s

adapter=base.derive("close_idle.py",code())
module,helper,targets=adapter.module,adapter.helper,adapter.targets
old_native=adapter.native
old_retained=adapter.retained

def permit(m,n):
    """Reuse the scoped retirement preconditions without touching the BPF pins."""
    run=base.tag(n)
    script=m.native("retire.sh").decode()
    before='sys exec "$run-retire" -c retire -- /trg-agent retire "$uid" "$ns"'
    need(script.count(before)==1 and "get deployment target-i"+str(n)+" " in script,"retirement parent")
    pre=script[:script.index(before)]
    pre=change(pre,'cfg=$1;inv=$2;receipt=$3','cfg=settings.json;inv=inventory.json;receipt=agent-created.jsonl')
    pre=change(pre,'node=$(jq -er','[[ $run == '+run+' ]]\nnode=$(jq -er')
    pre=change(pre,' (.status.containerStatuses|length)==1 and',r''' ([.spec.containers[0].env[]|select(.name=="TRG32_AGENT_PUBLIC")|.value]==[$c[0].agent_public]) and
 ([.spec.volumes[]|select(.name=="auth")]==[{name:"auth",hostPath:{path:("/run/"+$run+"-auth"),type:"DirectoryOrCreate"}}]) and
 ([.spec.containers[0].volumeMounts[]|select(.name=="auth" or .mountPath=="/app-auth")]==[{name:"auth",mountPath:"/app-auth"}]) and
 (.status.containerStatuses|length)==1 and''')
    return '(\n'+pre+r'''[[ $(k get namespace trg31-controls -o jsonpath='{.metadata.uid}') == "$(jq -er .controls_uid "$inv")" ]]
k -n trg31-controls get pods -o json |jq -e '(.items|length)==0' >/dev/null
sys get pods -o json |jq -e --arg r "$run" '
 all(.items[]; .metadata.name!=$r+"-agent" and .spec.serviceAccountName!="agent" and
 .metadata.labels["app.kubernetes.io/name"]!="controller")' >/dev/null
live
clear=$(sys exec "$run-retire" -c retire -- /trg-agent clear-permit "$uid" "$ns")
[[ $clear == trg32-permit-cleared ]]
live
echo "trg32-permit-cleared:$run"
)
'''

def native(m,n,k):
    src=old_native(m,n,k)
    if k!="close.sh":return src
    # Retire requires the maintenance Pod to stay running even after its first exec.
    # An unconfirmed retirement can use the separate Kept route below.
    s=change(src.decode(),' bash retire.sh settings.json inventory.json agent-created.jsonl',
              permit(m,n)+' bash retire.sh settings.json inventory.json agent-created.jsonl')
    return s.encode()

def retained(m,n,q,img,req,d):
    files=old_retained(m,n,q,img,req,d)
    # The native retire may have failed before the clear. Rechecking an empty directory is idempotent.
    s=change(files['access.sh'].decode(),'\npod retire\n','\n'+permit(m,n)+'pod retire\n')
    files['access.sh']=s.encode()
    return files

adapter.native=native
adapter.retained=retained
if __name__=="__main__":
    exec(compile("if True:\n"+code().split("if __name__=='__main__':\n",1)[1],
        'mixed16_close','exec'),vars(adapter))
