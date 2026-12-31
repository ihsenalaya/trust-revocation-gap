"""Separate processes use the pinned scripts. Only ephemeral local TCP sockets."""
import base64,copy,json,subprocess,sys,tempfile,zlib
from pathlib import Path
from uuid import UUID
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review as V
from review import R,C,need

def run(folder):
    p="import sys;sys.path.insert(0,sys.argv[1]);sys.path.insert(0,sys.argv[2]);import bench,json;print(json.dumps(bench.bench('offline','fixture')))"
    return subprocess.Popen([sys.executable,"-I","-B","-S","-c",p,str(folder),str(HERE)],stdout=subprocess.PIPE)
def check(k,d):
    summary=V.assess(d)
    need(summary["controls"]=="PASS" and
         summary["session_resumed"]==("FAIL" if k=="old" else "PASS"),"unexpected")
    for f,v in d["flows"].items():
        print(k,f,len(v["order"]),sum(x[2]=="ok" for x in v["order"]),v["events"][-1][:2])
    case=R.pod("demo","sample.azurecr.io","sha256:"+"e"*64,["aks-0","aks-1"],k+"0")
    pod=copy.deepcopy(case)
    node=str(UUID(int=1))
    uid=str(UUID(int=2))
    pod["metadata"].update(uid=uid,resourceVersion="1")
    pod["spec"]["nodeName"]="aks-0"
    pod["status"]=dict(phase="Succeeded",containerStatuses=[dict(name="loop",restartCount=0,
        imageID=case["spec"]["containers"][0]["image"],containerID="containerd://"+"7"*64,
        state=dict(terminated=dict(exitCode=0)))])
    d.update(pod_sha256=V.SHA(uid.encode()),run=case["metadata"]["name"])
    record=dict(case_sha256=V.SHA(R.encoded(case)),pod=pod,stdout=base64.b64encode(zlib.compress(R.encoded(d))).decode(),
                cluster_uid=node,node_uid=node,namespace_uid=node,boot=node)
    def verify():
        return V.inspect(R.encoded(case),R.encoded(record),"sha256:"+"e"*64)
    need(verify()[0]["session_resumed"]==summary["session_resumed"],"inspect")
    pod["spec"]["automountServiceAccountToken"]=True
    try:verify()
    except ValueError:pass
    else:raise AssertionError("token injection")
    d["flows"]["witness"]["order"].pop(4)
    try:V.assess(d)
    except ValueError:pass
    else:raise AssertionError("missing slot")
if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        folder=Path(tmp)
        for k,b in C.files().items():(folder/k).write_bytes(b)
        jobs={"old":run(C.SRC),"new":run(folder)}
        for k,j in jobs.items():
            b=j.communicate(timeout=36)[0]
            need(not j.returncode,"fixture")
            check(k,json.loads(b))
