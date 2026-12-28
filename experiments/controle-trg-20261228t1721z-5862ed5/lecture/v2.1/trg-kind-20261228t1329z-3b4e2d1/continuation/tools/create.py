"""Dedicated creation with capacity and version gates, never a fallback to any existing context."""
import os,subprocess as sp,sys,hashlib,time,re,shutil,json
from pathlib import Path
from src import lab
from src.lab import ROOT,LANE,NAME,CTX,KCFG,ID_FILE,PIN,NODE_SHA,ok
node="kindest/node:v1.35.0"
def read(*cmd):return sp.check_output(cmd,text=True,timeout=12,stderr=sp.PIPE).strip()
def sha(blob):return hashlib.sha256(blob).hexdigest()
def capacity():
    import cryptography,platform
    free=shutil.disk_usage('/mnt/c').free//2**20
    vol=shutil.disk_usage(ROOT).free//2**20
    mem=int(re.search(r'MemAvailable:\s+([0-9]+)',Path('/proc/meminfo').read_text())[1])//1024
    minimum=12288 if LANE=="p2" else 4096
    refs=json.loads(read("docker","image","inspect",node,"--format","{{json .RepoDigests}}"))
    vs=dict(python=platform.python_version(),cryptography=cryptography.__version__,kind=read("kind","version"),
            kernel=platform.release(),docker=read("docker","version","--format","{{.Server.Version}}"),
            kubectl=json.loads(read("kubectl","version","--client","-o","json"))["clientVersion"]["gitVersion"])
    target=dict(python="3.12.16",cryptography="48.0.1",kind="kind v0.31.0 go1.25.5 linux/amd64",
            kernel="6.6.87.2-microsoft-standard-WSL2",docker="29.6.1",kubectl="v1.36.1")
    threads=int(read("docker","info","--format","{{.NCPU}}"))
    checks=dict(space=free>=minimum,old_creation=free>1450,physical_floor=free>=1200,memory=mem>=2000,
        results=vol>=minimum,versions=vs==target,threads=threads==12,local_engine=read("docker","context","inspect","--format","{{.Endpoints.docker.Host}}").startswith("unix:") and (os.getenv("DOCKER_HOST","unix:").startswith("unix:")),
        node_digest=any(x.endswith("@"+NODE_SHA) for x in refs),
        vacant=not read("docker","ps","-aq","--filter","label=io.x-k8s.kind.cluster="+NAME)
            and NAME not in read("kind","get","clusters").split() and not any(p.exists()for p in (KCFG,ID_FILE,PIN)))
    return dict(campaign=lab.C,utc=lab.stamp()["utc"],lane=LANE,free_C_MiB=free,free_results_logical_MiB=vol,
        memory_MiB=mem,minimum_MiB=minimum,missing_MiB=max(0,minimum-free),threads=threads,
        node=NODE_SHA,versions=vs,checks=checks,blockers=[k for k,v in checks.items()if not v])
def newfile(p,data):
    with p.open('x')as f:json.dump(data,f,indent=2);f.flush();os.fsync(f.fileno())
def create():
    lab.verify_inputs()
    config='manifests/'+("p2-kind.yaml" if LANE=="p2" else "kind.yaml")
    cmd=["kind","create","cluster","--config",config,"--name",NAME,"--kubeconfig",str(KCFG),"--image",node]
    if LANE!="p2":cmd+=["--wait","120s"]
    ok(not capacity()["blockers"],"creation gates")
    with (ROOT/("logs/create"+lab.SUFFIX+".log")).open("xb")as f:
        proc=sp.Popen(cmd,stdout=f,stderr=sp.STDOUT);start=time.monotonic()
        try:
            while proc.poll() is None:
                lab.check_space()
                ok(time.monotonic()-start<240,"create deadline")
                time.sleep(.2)
            ok(proc.returncode==0,"kind create")
        finally:lab.stop(proc)
    nodes=read('kind','get','nodes','--name',NAME).split()
    ok(set(nodes)=={NAME+"-"+n for n in ("control-plane","worker","worker2")},"node set")
    ids={}
    for n in nodes:
        info=json.loads(read("docker","inspect",n))[0]
        ok(info["Image"]==NODE_SHA and info["Config"]["Labels"]["io.x-k8s.kind.cluster"]==NAME,"node pin")
        ids[n]=info["Id"]
    cfg=json.loads(lab.k("config","view","--minify","-o","json"))
    url=cfg["clusters"][0]["cluster"]["server"]
    ok(re.fullmatch(r"https://127[.]0[.]0[.]1:[0-9]+",url) and cfg["current-context"]==CTX,"dedicated server")
    ids["system_uid"]=lab.get('namespace','kube-system')["metadata"]["uid"]
    newfile(ID_FILE,ids)
    newfile(PIN,dict(config=sha(KCFG.read_bytes()),server=sha(url.encode()),lane=LANE,campaign=lab.C))
    lab.identity()
    if LANE=="p2":
        from .p2_bootstrap import bootstrap
        bootstrap()
    provision()
    if LANE=="kindnet":
        from . import images
        images.deploy(lab,images.oci.verify(ROOT.parent/"runtime/images.oci.tar"),preload="both",install=True)
def provision():
    lab.check_space()
    lab.identity()
    crd="artifacttrustassessments.trust.trustgap.io"
    lab.validate_nodes(lab.get("nodes")["items"])
    ok(not lab.get('ns','-l',lab.L+'='+lab.C)['items'],"campaign residues")
    pods=lab.get("pods","-A")["items"]
    ok(all(x["metadata"]["namespace"] in ("kube-system","local-path-storage")for x in pods),"unexpected tenants")
    if not lab.k("get","crd",crd,"--ignore-not-found","-o","name").strip():
        lab.k("create","-f","work/operator/config/crd/bases/trust.trustgap.io_artifacttrustassessments.yaml")
    lab.k("wait","--for=condition=Established","crd/"+crd,"--timeout=30s",timeout=40)
    lab.preflight()
    path=ROOT/("inventory/initial-pods"+lab.SUFFIX+".txt")
    if not path.exists():
        with path.open('x')as f:
            print("namespace name uid",file=f)
            for x in lab.get("pods","-A")["items"]:
                m=x["metadata"];print(m["namespace"],m["name"],m["uid"],file=f)
    lab.log("provisioned",lane=LANE)
def main():
    ok(sys.argv[1:] in (["--check"],["--create"],["--check-owned"]),"explicit action")
    lock=lab.activate()
    if sys.argv[1:]==["--check-owned"]:
        lab.verify_inputs();lab.preflight();return
    state=capacity()
    print(json.dumps(state,indent=2))
    if state["blockers"]:raise SystemExit(75)
    if sys.argv[1:]==["--create"]:create()
if __name__=="__main__":main()
