"""Produce a UID-pinned retirement batch. Never delete a namespace, volume, cluster, foreign object or CA automatically."""
from pathlib import Path
import sys,os,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab,need,key,resource,dump,sha,NS,SYS

def retirement(lab):
    permit=lab.p
    need(all(permit.get(k)is True for k in ('end_window','verified_backup','preserved_live_probes','independent_review',
                                           'all_workloads_gone','local_agent_retired','no_foreign_dependents')),'cleanup authorization')
    # The operating team can inspect and sign this exact list before using the Kubernetes DeleteOptions API.
    for ns in [NS,SYS]:
        for item in lab.raw(['get','pods','-n',ns,'-o','json'])['items']:
            need(ns==SYS and item['metadata']['labels'].get('app.kubernetes.io/part-of')==NS,'live workloads')
    result=[]
    for o in reversed(lab.docs):
        if o['kind']=='Namespace' or key(o) not in lab.owned:continue
        lab.verify()
        cur=lab.live(o)
        m=cur['metadata']
        need(m['labels']['trg31.io/run']==permit['run'],'foreign object')
        if o['kind']=='Deployment' and m.get('namespace')==NS:need(cur['spec']['replicas']==0,'still desired')
        if o['kind']=='DaemonSet':need(cur['status'].get('currentNumberScheduled')==0,'still scheduled')
        result.append(dict(resource=resource(o),namespace=m.get('namespace'),expected=sha(dump(cur)),
                           options=dict(apiVersion='v1',kind='DeleteOptions',propagationPolicy='Foreground',
                                      preconditions=dict(uid=m['uid'],resourceVersion=m['resourceVersion']))))
    return dict(run=permit['run'],review_required=True,delete=result)
if __name__=='__main__':
    os.umask(0o077)
    x=Lab(Path(sys.argv[1]),sys.argv[2])
    try:
        job=retirement(x)
        with Path(sys.argv[3]).open('xb')as f:
            f.write(dump(job))
            f.flush()
            os.fsync(f.fileno())
    finally:x.close()
