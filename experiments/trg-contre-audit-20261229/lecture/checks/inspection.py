"""Instancié seulement sous la chaîne privée de verrous. Aucune commande mutante."""
import os,subprocess as sp,datetime,json,hashlib,sys,shutil,tempfile,fcntl
from pathlib import Path
from src import lab,runner
from tools.p2_bootstrap import verify_namespaces
def req(b,why):
    if not b: raise ValueError(why)
def read(p):return json.loads(Path(p).read_bytes())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def cmd(*a):return sp.check_output(a,stdin=sp.DEVNULL,timeout=40)
req(Path.cwd()==lab.ROOT and lab.LANE=='p2' and lab.KCFG.resolve()==lab.KCFG,'wrong context')
for fd in (14,19,20,22):
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
lab.verify_inputs()
journal=sha(lab.J)
req(journal=='2e06eda70e3fc7e44a54f6e472c5c5fc769718ae12c34d92006b0c9049684f5a' and lab.J.read_bytes().startswith(lab.prefix24()),'journal')
done,pending=runner.validate(runner.journal())
req(not pending and len(done)==42,'session')
b=lab.ROOT.parent/'backup-p2'
sp.run(['sha256sum','-c','--quiet','SHA256SUMS'],check=True,cwd=b)
f=lab.ROOT/'inventory/initial-pods-p2.txt'
req(sha(b/'logs/attempts.jsonl')==journal and sha(f)==sha(b/'inventory/initial-pods-p2.txt')==sha(Path(os.environ['A24'])/'continuation/inventory/initial-pods-p2.txt'),'backup')
snap=Path(os.environ['ROLLBACK'])
before=read(snap/'snapshot.json')
req(sha(snap/'snapshot.json')=={s[66:]:s[:64] for s in (snap/'manifests.before').read_text().splitlines()}['snapshot.json'],'snapshot')
for key,path in [('config',lab.KCFG),('inventory',lab.ID_FILE),('pin',lab.PIN)]:req(sha(path)==before[key],key)
pin=read(lab.PIN)
ids=read(lab.ID_FILE)
system=ids.pop('system_uid')
req(set(cmd('docker','ps','-aq','--no-trunc').decode().split())==set(ids.values())==set(before['nodes']) and len(ids)==3,'containers')
vols=set()
for node in json.loads(cmd('docker','inspect',*ids.values())):
    n=node['Name'][1:];old=before['nodes'][node['Id']]
    req(ids[n]==node['Id'] and node['Config']['Labels']['io.x-k8s.kind.cluster']==lab.NAME and node['Image']==old['image']==lab.NODE_SHA and node['State']['Running'],'node')
    vol=sorted(m['Name']for m in node['Mounts']if m['Type']=='volume')
    req(old['port']==node['HostConfig']['PortBindings'] and vol==old['mounts'],'volumes')
    vols.update(vol)
req(set(cmd('docker','volume','ls','-q').decode().split())==vols,'volumes')
tmp=tempfile.TemporaryDirectory()
def k(*args):
    return json.loads(cmd('/usr/local/bin/kubectl','--context',lab.CTX,'--kubeconfig',str(lab.KCFG),'--cache-dir',tmp.name,'--request-timeout=12s',*args,'-o','json'))
def get(*args):return k('get',*args)['items']
conf=k('config','view','--minify')
req(conf['current-context']==lab.CTX and hashlib.sha256(conf['clusters'][0]['cluster']['server'].encode()).hexdigest()==pin['server'] and pin['config']==sha(lab.KCFG),'context')
verify_namespaces(get('ns'),system)
req(not get('artifacttrustassessments','-A'),'ATA')
nodes=get('nodes')
lab.validate_nodes(nodes)
node=next(n['metadata']['uid']for n in nodes if n['metadata']['name']==lab.NAME+'-control-plane')
pre={r[1]:r[2]for r in map(str.split,f.read_text().splitlines()[1:])}
pods=get('pods','-A')
req(len(pre)==len(pods)==14 and set(pre)=={p['metadata']['name']for p in pods},'foreign')
rows=list(map(json.loads,(lab.ROOT/'inventory/p2-bootstrap.jsonl').read_bytes().splitlines()))
agents=[p for p in pods if p['metadata']['labels'].get('k8s-app')=='cilium']
req(len(agents)==3 and {p['metadata']['uid']for p in agents}=={p['uid']for p in rows[-1]['agents']},'cilium')
diff=[]
for pod in pods:
    m=pod['metadata'];ann=m.get('annotations',{})
    req(m['namespace']in ('kube-system','local-path-storage') and pod['status']['phase']=='Running' and all(c['ready']for c in pod['status']['containerStatuses']),'ready')
    if m['uid']!=pre[m['name']]:
        role=m['name'].removesuffix('-'+lab.NAME+'-control-plane')
        req(role in ('etcd','kube-apiserver','kube-scheduler','kube-controller-manager'),'unknown')
        diff.append(dict(component=role,created=m['creationTimestamp'],mirror='kubernetes.io/config.mirror' in ann,source_file=ann.get('kubernetes.io/config.source')=='file',owner=any(o['kind']=='Node'and o['uid']==node for o in m.get('ownerReferences',[]))))
req(sha(lab.J)==journal,'append')
free=shutil.disk_usage('/mnt/c').free//2**20
mem=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))//1024
try:lab.check_space()
except RuntimeError as err:
    req(str(err)=='insufficient storage or memory','unexpected guard')
    reason=str(err)
else:reason='identity or qualification pending'
images={c['image'].split('@')[0].split(':')[-1] for p in agents for c in p['spec']['containers'] if c['name']=='cilium-agent'}
req(images=={'v1.20.6'},'agent version')
print(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),backup_files=len((b/'SHA256SUMS').read_text().splitlines()),backup_manifest=sha(b/'SHA256SUMS'),protocol=sha(lab.ROOT.parent/'protocol.yaml'),journal=journal,pending=0,cluster_uid=True,namespace_uids=True,containers=3,volumes=len(vols),cilium_agents=3,cilium_install=rows[0]['version'],ready_nodes=3,inventory=sha(f),matched=len(pre)-len(diff),total=len(pre),diff=diff,free_C_MiB=free,mem_MiB=mem,linux_MiB=shutil.disk_usage(str(Path.home())).free//2**20,engine=cmd('docker','version','--format','{{.Server.Version}}').decode().strip(),admitted=False,reason=reason,live_image_tags=sorted(images)),indent=2))
sys.exit(75)
