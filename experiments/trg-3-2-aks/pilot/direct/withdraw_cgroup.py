"""Emit separate C03 check/access scripts. Original C02 check remains unchanged."""
import argparse
from hashlib import sha256
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from pinfix import replace

GUARD=r'''[[ $run == trg32-pilot-c-02 ]]
jq -e --arg run "$run" '.run==$run and .stage=="wait" and .exit!=0' status.json >/dev/null
jq -e --arg uid "$uid" '
 [.[] | select(.kind=="Pod" and .uid==$uid and .node!=null and .deleted==null and
 .init_statuses[0].name=="trg31-gate" and .init_statuses[0].state.terminated.exitCode!=0 and
 (.statuses[0].state.running==null) and .statuses[0].state.terminated==null and
 (.statuses[0].containerID==null) and (.statuses[0].restartCount//0)==0)]|length==1' trg31-protected.json >/dev/null
'''


def scripts():
    original=(HERE/'empty-check.sh').read_text()
    if sha256(original.encode()).hexdigest()!='2a9c419c05f544895ead042c7a263445d8ada2535e3ca852a5e8963ff4eb928c':
        raise ValueError('check changed')
    mid=original.index('jq -e --arg r "$run" --arg node "$node"')
    src=original[:mid]+GUARD+original[mid:]
    src=replace(src,'.phase=="Failed" and .node==$node and','.node==$node and .deleted==null and')
    src=replace(src,'.statuses[0].state.terminated.exitCode==1 and',
        '''((.phase=="Running" and .statuses[0].state.running!=null) or
    (.phase=="Failed" and .statuses[0].state.terminated!=null)) and''')
    src=replace(src,'{run:$run,pod:$uid,audit_uid:$audit','{retry:"trg32-pilot-c-03",run:$run,pod:$uid,audit_uid:$audit')
    src=replace(src,'purpose:"read-only-check-after-early-failure"','purpose:"read-only-check-after-init-failure"')
    access=(HERE/'empty-access.sh').read_text()
    if sha256(access.encode()).hexdigest()!='b9894e38e4a87255d878d7fcefd00a9ef637b8f4781b87a02e1512d5d3b07c3f':
        raise ValueError('access changed')
    access=replace(access,'.purpose=="read-only-check-after-early-failure"','.purpose=="read-only-check-after-init-failure" and .retry=="trg32-pilot-c-03"')
    access=replace(access,'.probe.first.gates.ro==true and','.probe.first.state.secure==true and .probe.first.gates.ro==true and')
    return {'empty-check-c03.sh':src,'empty-access-c03.sh':access}


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--dest',required=True,type=Path)
    opt=p.parse_args()
    outputs=scripts()
    outputs['empty_check.py']=(HERE/'empty_check.py').read_text()
    opt.dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,data in outputs.items():
        with (opt.dest/k).open('xb') as f:f.write(data.encode())

