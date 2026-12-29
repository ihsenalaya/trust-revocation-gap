"""Delete only the dedicated local kind, after cluster, namespace, volume and container checks."""
import sys,json,subprocess as sp,os
from pathlib import Path
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import lab
from src.lab import ok
def main():
    lease=lab.activate()
    ids=json.loads(lab.ID_FILE.read_text())
    actual=lab.cmd(['docker','ps','-aq','--no-trunc','--filter','label=io.x-k8s.kind.cluster='+lab.NAME]).decode().split()
    if not actual and not lab.KCFG.exists():print('already removed');return
    lab.identity()
    ok(set(actual)==set(ids.values())-{ids['system_uid']} and len(actual)==3,'cluster ownership')
    ok(lab.get('ns','kube-system')['metadata']['uid']==ids['system_uid'],'uid mismatch')
    ok(not lab.get('namespaces','-l',lab.L+'='+lab.C)['items'],'remaining namespaces')
    ok(not lab.get('artifacttrustassessments','-A')['items'],'remaining ATA')
    namespaces=lab.get("namespaces")["items"]
    if lab.LANE=="p2":
        from tools.p2_bootstrap import verify_namespaces
        verify_namespaces(namespaces,ids["system_uid"])
    else:
        ns={x["metadata"]["name"] for x in namespaces}
        ok(ns=={'default','kube-public','kube-node-lease','kube-system','local-path-storage'},'unknown namespace')
    pods=lab.get('pods','-A')['items']
    ok(all(x['metadata']['namespace'] in ['kube-system','local-path-storage'] for x in pods),'unexpected workload')
    before=set(line.split()[2] for line in (C/('inventory/initial-pods'+lab.SUFFIX+'.txt')).read_text().splitlines()[1:] if line.strip())
    after={p['metadata']['uid'] for p in pods}
    report=dict(control_uid_match=True,campaign_namespaces=0,remaining_assessments=0,
                initial_system_pods=len(before),final_system_pods=len(after),
                changed_system_uids=sorted(before^after),unhealthy=[p['metadata']['name'] for p in pods if p['status']['phase']!='Running'],
                preexisting_other_clusters='not queried or modified via Kubernetes')
    ok(not report['unhealthy'] and not report['changed_system_uids'],'unexpected system change')
    volumes=[]
    for n in actual:
        v=lab.cmd(['docker','inspect','--format','{{json .Mounts}}',n])
        volumes.extend(x['Name'] for x in json.loads(v) if x['Type']=='volume')
    print(report,flush=True)
    if sys.argv[1:]!=['--delete-owned']:return
    sys.path.insert(0,str(C.parent/"tools"))
    import preclose24 as preclose
    preclose.require_fresh(lab.LANE)
    from src import runner
    done,pending=runner.validate(runner.journal())
    ok(not pending,"interrupted campaign")
    for record in done.values():runner.replay(record)
    save=C.parent/('backup-'+lab.LANE)
    ok(save.is_dir() and save.resolve()==save and (save/'SHA256SUMS').is_file(),'verified backup required')
    import hashlib
    for tree in ('logs','raw','pilots','inventory'):
        for file in (C/tree).rglob('*'):
            if not file.is_file() or file.name=="calls.jsonl":continue
            copy=save/file.relative_to(C)
            ok(copy.is_file() and copy.resolve()==copy and hashlib.sha256(copy.read_bytes()).digest()==hashlib.sha256(file.read_bytes()).digest(),'backup mismatch')
    preclose.require_fresh(lab.LANE)
    lab.cmd(['kind','delete','cluster','--name',lab.NAME,'--kubeconfig',str(lab.KCFG)],timeout=240)
    ok(not lab.cmd(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster='+lab.NAME]).strip(),'remaining kind node')
    report['volumes_remaining']=sorted(set(volumes)&set(lab.cmd(['docker','volume','ls','-q']).decode().split()))
    ok(not report['volumes_remaining'],'remaining volumes')
    if lab.KCFG.exists():
        ok(lab.KCFG.resolve()==lab.KCFG,'config link')
        lab.KCFG.unlink()
    report.update(kind_removed=True,credential_file_remaining=lab.KCFG.exists(),time=lab.stamp())
    (C/('inventory/cleanup'+lab.SUFFIX+'.json')).write_text(json.dumps(report,indent=2))
if __name__=='__main__':main()
