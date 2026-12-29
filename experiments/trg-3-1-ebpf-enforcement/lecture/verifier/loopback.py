"""Exercice TCP strictement sur loopback. Aucune mesure Kubernetes."""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import NS,ROLES,text_bytes

def smoke(root):
    p=dict(run='test-loopback',namespace='trg31-protected',assessment_uid='test-assessment',
           workload_uid='test-workload',image='test@sha256:'+'1'*64,backend='C',generation=2,
           start_ns=time.time_ns()+2*NS,duration_s=5,
           peers={r:dict(uid='test-'+r,name=r,node='test-node',ip='127.0.0.'+str(i+2))for i,r in enumerate(ROLES)})
    path=root/'plan.json'
    path.write_bytes(text_bytes(p))
    tasks=[]
    for role,peer in p['peers'].items():
        env=dict(os.environ,TRG31_NAMESPACE=p['namespace'],TRG31_PLAN_FILE=str(path),TRG31_ROLE=role,POD_IP=peer['ip'],
                 POD_UID=peer['uid'],NODE_NAME=peer['node'],TRG31_HOLD='0')
        with (root/(role+'.jsonl')).open('xb')as fp:
            tasks.append(subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).with_name('probe.py')),'--loopback-test'],stdout=fp,env=env))
    if any(t.wait(timeout=12)for t in tasks):
        raise RuntimeError('loopback')
    return p


if __name__=='__main__':
    import verify as v
    with tempfile.TemporaryDirectory()as d:
        path=Path(d)
        p=smoke(path)
        v.plan_ok(p,local=True)
        clk=v.Clock()
        logs={role:v.journal((path/(role+'.jsonl')).read_bytes(),p,role,clk)for role in ROLES}
        traces=v.probe_trace(p,logs,clk)
        clk.check()
        v.need(len(traces)==160 and all(x['outcome']=='ok'for x in traces),'loopback_failed')
        print('TCP local seulement. 160 échanges, 80 connexions neuves et 4 persistantes, 8 flux.')
