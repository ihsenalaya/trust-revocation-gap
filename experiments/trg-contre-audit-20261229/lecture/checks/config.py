"""Contrôle administratif de lecture seule. Pas de modification de configuration."""
import json,re,os,subprocess as sp,datetime,hashlib
from pathlib import Path
src=Path(__file__).with_name('inspection.py')
# Les mêmes préconditions de propriété qu'au relevé précédent. Aucun accès aux charges applicatives.
if hashlib.sha256(src.read_bytes()).hexdigest()!=Path(__file__).with_name('inspection.sha256').read_text().split()[0]:raise ValueError('version')
try:exec(compile(src.read_text(),str(src),'exec'))
except SystemExit as exc:
    if exc.code!=75:raise
else:raise RuntimeError('contrat inattendu')
req(all(t['mirror'] and t['owner'] and t['source_file']for t in diff),'foreign')
keys=['identity-max-jitter','identity-change-grace-period','identity-management-mode','policy-default-local-cluster','enable-k8s-networkpolicy','enable-policy','enable-node-selector-labels']
def norm(s):return re.sub(r'[^a-z]','',s.lower()).removeprefix('cilium')
def filtered(row):
    out={}
    if isinstance(row,dict):
        for name,val in row.items():
            if isinstance(val,dict):out.update(filtered(val))
            elif norm(name) in map(norm,keys) and re.fullmatch(r'[a-zA-Z0-9.-]{1,28}',str(val)):out[name]=val
    return out
cm=k('get','configmap','cilium-config','-n','kube-system')
rec=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),configmap=filtered(cm['data']),agents=[],admin_only=True,admitted=False)
for pod in sorted(agents,key=lambda p:p['spec']['nodeName']):
    n=pod['metadata']['name']
    c=next(x for x in pod['spec']['containers'] if x['name']=='cilium-agent')
    status=next(x for x in pod['status']['containerStatuses'] if x['name']=='cilium-agent')
    req(status['ready']and c['image'].split('@')[0].endswith(':v1.20.6'),'version')
    cp=sp.run(['/usr/local/bin/kubectl','--context',lab.CTX,'--kubeconfig',str(lab.KCFG),'--cache-dir',tmp.name,'--request-timeout=12s','exec','-n','kube-system',n,'-c','cilium-agent','--','cilium-dbg','config','--all','-o','json'],timeout=20,capture_output=True,stdin=sp.DEVNULL)
    req(cp.returncode==0,'config')
    cfg=json.loads(cp.stdout)
    envvars=[x['name']for x in c.get('env',[])if norm(x['name'])in map(norm,keys)]
    flags=[x for x in c.get('args',[])if norm(x.split('=')[0])in map(norm,keys)]
    checkpod=k('get','pod',n,'-n','kube-system')
    req(checkpod['metadata']['uid']==pod['metadata']['uid'] and status['containerID']==next(x for x in checkpod['status']['containerStatuses'] if x['name']=='cilium-agent')['containerID'],'agent continuity')
    rec['agents'].append(dict(role=pod['spec']['nodeName'].removeprefix(lab.NAME+'-'),image_id=status['imageID'].split('@')[-1].split('://')[-1],agent_start=status['state']['running']['startedAt'],restarts=status['restartCount'],variables=envvars,explicit_options=flags,config=filtered(cfg),exit=cp.returncode))
req(journal==sha(lab.J),'journal')
with Path(os.environ['B'],'private','cilium.json').open('x')as file:json.dump(rec,file,indent=2)
