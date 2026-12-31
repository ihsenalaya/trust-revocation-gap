"""Generate four private control Pods without network or Kubernetes calls."""
import argparse,json,re
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import context as C

OLD="sha256:400c0a1f56cc27a98dad2d3c707a4c48b20d9f74b4618dfa7fda0d1885eabcd1"
ORDER=("old0","new0","new1","old1")
NS="trg31-hc-u"

def need(ok,key):
    if not ok:raise ValueError(key)

def pod(trial,registry,digest,nodes,cell):
    need(cell in ORDER and re.fullmatch("[a-z][a-z0-9]{2,12}",trial),"cell")
    need(re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",registry) and
         re.fullmatch(r"sha256:[a-f0-9]{64}",digest) and digest!=OLD,"image")
    need(len(nodes)==2 and len(set(nodes))==2 and all(re.fullmatch(r"aks-[0-9a-z-]+",n) for n in nodes),"nodes")
    ref="/trg/d32-probes@"+OLD if cell.startswith("old") else "/trg/d32-probes@"+digest
    labels={"trg32.io/recovery":trial,"trg32.io/cell":cell}
    env=[dict(name=k,valueFrom=dict(fieldRef=dict(apiVersion="v1",fieldPath=f))) for k,f in
         (("POD_NAME","metadata.name"),("POD_UID","metadata.uid"))]
    c=dict(name="loop",image=registry+ref,imagePullPolicy="IfNotPresent",
           command=["python3","-I","-B","-S","-c",C.source(HERE/"bench.py").decode("ascii")],
           env=env,securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,
             privileged=False,capabilities=dict(drop=["ALL"])),
           resources=dict(requests={"cpu":"100m","memory":"32Mi"},limits={"cpu":"1","memory":"96Mi"}))
    spec=dict(serviceAccountName="workload",automountServiceAccountToken=False,enableServiceLinks=False,
              nodeSelector={"kubernetes.io/hostname":nodes[int(cell[-1])]},
              activeDeadlineSeconds=110,terminationGracePeriodSeconds=4,restartPolicy="Never",
              securityContext=dict(runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,seccompProfile=dict(type="RuntimeDefault")),
              containers=[c])
    return dict(apiVersion="v1",kind="Pod",metadata=dict(namespace=NS,name="trg32-r-"+trial+"-"+cell,labels=labels),spec=spec)

def encoded(doc):return (json.dumps(doc,separators=(",",":"),sort_keys=True)+"\n").encode()

def main():
    a=argparse.ArgumentParser()
    for k in ("trial","registry","digest"):a.add_argument("--"+k,required=True)
    a.add_argument("--nodes",nargs=2,required=True)
    a.add_argument("--out",type=Path,required=True)
    opt=a.parse_args()
    files={cell:encoded(pod(opt.trial,opt.registry,opt.digest,opt.nodes,cell)) for cell in ORDER}
    shell=C.source(HERE/"loop.sh")
    opt.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for cell,body in files.items():
        dest=opt.out/cell
        dest.mkdir(mode=0o700)
        for k,b in (("case.json",body),("loop.sh",shell)):
            with (dest/k).open("xb") as h:h.write(b)
        print(cell,"case_sha256",C.sha(body))
    print("loop_sha256",C.sha(shell))
if __name__=="__main__":main()
