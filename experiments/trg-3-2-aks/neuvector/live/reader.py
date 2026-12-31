"""HTTP comparison. Read the three granted Pods and two decision stores by exact name."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os,json,time,ssl,http.client,re
now=time.time_ns
mono=time.monotonic_ns
base=Path("/var/run/secrets/kubernetes.io/serviceaccount")
ctx=ssl.create_default_context(cafile=str(base/"ca.crt"))
headers={"Authorization":"Bearer "+(base/"token").read_text().strip()}
ns="trg31-hc-a"
sys="trg31-hc-u"
run=os.environ["RUN"]
target=os.environ["TARGET"]
start=int(os.environ["START_UTC_NS"])
def check(ok):
    if not ok:raise ValueError("reader_scope")
check(re.fullmatch(r"nv32h-0[1-8]-[12]",run) and re.fullmatch("target-[a-z0-9]+-[a-z0-9]{5}",target))
paths={"target":(ns,"pods",target),"client":(sys,"pods",run+"-client"),"witness":(sys,"pods",run+"-witness"),
       "anchor":(ns,"configmaps","trg31-anchor"),"journal":(sys,"configmaps",run)}
clients={k:http.client.HTTPSConnection(os.environ["KUBERNETES_SERVICE_HOST"],443,context=ctx,timeout=.44) for k in paths}
def read(role):
    n,t,name=paths[role]
    conn=clients[role]
    before=now()
    conn.request("GET","/api/v1/namespaces/"+n+"/"+t+"/"+name,headers=headers)
    r=conn.getresponse()
    data=r.read(128*1024+1)
    after=now()
    check(r.status==200 and len(data)<=128*1024)
    d=json.loads(data)
    m=d["metadata"]
    check(m["namespace"]==n and m["name"]==name)
    out=dict(uid=m["uid"],rv=m["resourceVersion"],before_ns=before,after_ns=after,code=r.status,deleting=m.get("deletionTimestamp") is not None)
    if t=="configmaps":
        out["value"]=d["data"]
    else:
        status,=d["status"]["containerStatuses"]
        cid=status["containerID"]
        check(re.fullmatch("containerd://[a-f0-9]{64}",cid))
        out.update(node=d["spec"]["nodeName"],ip=d["status"]["podIP"],image_id=status["imageID"],
                   container=cid.split("://")[1],ready=status["ready"],restart_count=status["restartCount"],
                   running="running" in status["state"] and d["status"]["phase"]=="Running")
    return out
origin=mono()+start-now()
def emit(x): print(json.dumps(x,separators=(",",":")),flush=True)
check(origin>mono()+3*10**9)
seen={}
with ThreadPoolExecutor(5) as pool:
    for pre in range(2):
        x=dict(zip(paths,pool.map(read,paths)))
        check(x["journal"]["value"]["record"]==x["anchor"]["value"]["record"] or pre==0)
    emit({"event":"pre","utc_ns":now()})
    # No read is scheduled during the long warm-up. Never reuse idle TLS
    # connections for sample 0. No retry or sampling-window change.
    for client in clients.values():
        client.close()
    for i in range(161):
        due=origin+i*500000000
        time.sleep(max(0,(due-mono())/1e9))
        x=dict(zip(paths,pool.map(read,paths)))
        extra={}
        for k in ("journal","anchor"):
            r=x.pop(k)
            if seen.get(k)!=r["rv"]:
                seen[k]=r["rv"]
                extra[k]=r
        emit(dict(seq=i,pods=x,stores=extra,heads=seen))
for client in clients.values():client.close()
