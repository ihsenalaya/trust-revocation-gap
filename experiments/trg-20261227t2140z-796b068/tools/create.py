from pathlib import Path
import subprocess as sp,sys,os,time,json,shutil
os.chdir(Path(__file__).resolve().parents[1])
cluster='trg-796b068'
node='kindest/node:v1.35.0@sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661'
config=Path('tmp/kind.conf').absolute()
config.parent.mkdir(exist_ok=True)
assert cluster not in sp.check_output(['kind','get','clusters'],text=True).split() and not config.exists()
assert not sp.check_output(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster='+cluster]).strip()
assert node.split('@')[1] in sp.check_output(['docker','image','inspect','kindest/node:v1.35.0','--format','{{json .RepoDigests}}'],text=True)
assert shutil.disk_usage('/mnt/c').free>1450*1024**2
# kind checks local presence by exact tag. Verify the pinned image before use and again on all containers.
cmd=['kind','create','cluster','--config','manifests/kind.yaml','--name',cluster,'--kubeconfig',str(config),'--image',node.split('@')[0],'--wait','120s']
print(' '.join(cmd),flush=True)
if sys.argv[1:]!=['--create']:print('dry-run local, no mutation');sys.exit(0)
with open('logs/create.log','a') as log:
    p=sp.Popen(cmd,stdout=log,stderr=sp.STDOUT)
    start=time.monotonic()
    while p.poll() is None:
        free=shutil.disk_usage('/mnt/c').free//1024**2
        if free<1200 or time.monotonic()-start>240:
            p.terminate()
            p.wait(timeout=10)
            raise SystemExit('guard triggered')
        time.sleep(.2)
    if p.returncode:raise SystemExit(p.returncode)
nodes=sp.check_output(['kind','get','nodes','--name',cluster],text=True).split()
assert set(nodes)=={cluster+'-'+r for r in ['control-plane','worker','worker2']}
ids={n:sp.check_output(['docker','inspect','--format','{{.Id}}',n],text=True).strip() for n in nodes}
assert all(sp.check_output(['docker','inspect','--format','{{.Image}}',n],text=True).strip()==node.split('@')[1] for n in nodes)
cmd=['kubectl','--context','kind-'+cluster,'--kubeconfig',str(config),'get','ns','kube-system','-o','jsonpath={.metadata.uid}']
ids['system_uid']=sp.check_output(cmd,text=True)
Path('inventory/cluster-id.json').write_text(json.dumps(ids,indent=2))
print('ok',nodes)
