"""Lecture seule avec adaptateur hôte injecté et déjà autorisé. Aucun contexte par défaut."""
import re
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from replay import EPS, HEX, ID, NS, need, number

ROOT="/sys/fs/cgroup"
UUID=re.compile("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def frame(plan,stream,node,seq,read):
    """Appeler au rythme prévu par l'opérateur. Une erreur de lecture invalide le passage."""
    begin=time.monotonic_ns()
    low=time.time_ns()
    result=read()
    high=time.time_ns()
    elapsed=time.monotonic_ns()-begin
    need(0<=high-low and abs(elapsed-(high-low))<=EPS,"clock_jump")
    return dict(result,stream=stream,node=node,seq=seq,run=plan["run"],boot=plan["boot"],
                lo=low-EPS,hi=high+EPS,valid=True)


def api(plan,dep,sets,pods):
    """Objets provenant de listes complètes, lues en direct par le collecteur autorisé."""
    def meta(o):
        x=o["metadata"]
        need(x["uid"] and x["resourceVersion"] and x["namespace"]==plan["namespace"],"api_scope")
        return x
    def parent(x,kind):
        r,=x["ownerReferences"]
        need(r["apiVersion"]=="apps/v1" and r["controller"] is True and r["kind"]==kind,"parent")
        return r["name"],r["uid"]
    def app(s):
        x,=s["containers"]
        need(x["name"]=="app" and x["image"]==plan["image"],"app")
    dm=meta(dep)
    label="trg31.io/target"
    need(dep["kind"]=="Deployment" and dm["uid"]==plan["workload_uid"] and dm["name"]=="target"
         and dep["spec"]["selector"]["matchLabels"][label]=="target","deployment")
    for group in (sets,pods):
        need(group["metadata"]["resourceVersion"] and not group["metadata"].get("continue"),"pagination")
    owners=set()
    for rs in sets["items"]:
        m=meta(rs)
        need(rs["kind"]=="ReplicaSet" and parent(m,"Deployment")==("target",dm["uid"]) and
             rs["spec"]["template"]["metadata"]["labels"][label]=="target","rs")
        app(rs["spec"]["template"]["spec"])
        owners.add((m["name"],m["uid"]))
    items=[]
    for pod in pods["items"]:
        m=meta(pod)
        ref=parent(m,"ReplicaSet")
        need(pod["kind"]=="Pod" and ref in owners and m["labels"][label]=="target","pod")
        app(pod["spec"])
        items.append(dict(uid=m["uid"],name=m["name"],rs_uid=ref[1],workload_uid=dm["uid"],node=pod["spec"].get("nodeName",""),
                          rv=m["resourceVersion"],phase=pod["status"]["phase"],image=plan["image"],target="target"))
    return dict(items=items,selector="target",workload_uid=dm["uid"],list_rv=pods["metadata"]["resourceVersion"])


def roots(uid):
    need(UUID.fullmatch(uid),"pod_uid")
    for qos in ("","burstable","besteffort"):
        name="kubepods"+("-"+qos if qos else "")
        parent="kubepods.slice/"+(name+".slice/" if qos else "")
        yield ROOT+"/"+parent+name+"-pod"+uid.replace("-","_")+".slice"
        yield ROOT+"/kubepods/"+(qos+"/" if qos else "")+"pod"+uid


def proc(fs,pid,app):
    need(number(pid),"pid")
    base="/proc/"+str(pid)
    def stat():
        data=fs.cat(base+"/stat")
        need(data.startswith(str(pid)+" ("),"stat")
        parts=data.rsplit(")",1)[1].split()
        need(parts[0] not in ("Z","X"),"zombie")
        return int(parts[19]),int(parts[11])+int(parts[12])
    start,ticks=stat()
    ns,=[line for line in fs.cat(base+"/status").splitlines() if line.startswith("NSpid:")]
    need(int(ns.split()[1])==pid and len(ns.split())>=3,"pid_namespace")
    path,=[line[3:] for line in fs.cat(base+"/cgroup").splitlines() if line.startswith("0::")]
    need(path==app[len(ROOT):] and stat()[0]==start,"pid_binding")
    return dict(pid=pid,start=start,ticks=ticks,role="pid1" if int(ns.split()[-1])==1 else "descendant")


class Reader:
    """Une instance par nœud. Un adaptateur de confiance fournit toutes les lectures."""
    def __init__(self,plan,node,guard):
        need(plan["namespace"]=="trg31-protected" and node in plan["nodes"],"node")
        self.p,self.node,self.guard=plan,node,guard
        self.uids=set()
        self.cids={}

    def open(self):
        # The host must authenticate identity/lease and hold the lock before each sample.
        fs=self.guard.verified_reader(self.p,self.node)
        need(fs.cat("/proc/sys/kernel/random/boot_id").strip()==self.p["boot"],"boot")
        return fs

    def cri(self):
        fs=self.open()
        items=[]
        for item in fs.crictl_ps_all()["containers"]:
            l=item["labels"]
            if l.get("io.kubernetes.pod.namespace")!=self.p["namespace"]:
                continue
            uid,cid=l["io.kubernetes.pod.uid"],item["id"]
            need(UUID.fullmatch(uid) and HEX.fullmatch(cid),"cri_identity")
            self.uids.add(uid)
            role=item["metadata"]["name"]
            need(role in ("app","trg31-gate"),"unexpected_container")
            need(self.cids.setdefault(cid,(uid,role))==(uid,role),"cid_binding")
            if role!="app":
                continue
            need(item["image"]["image"]==self.p["image"] and
                 item["imageRef"].split("@")[-1]==self.p["image"].split("@")[-1],"cri_image")
            if item["state"]=="CONTAINER_RUNNING":
                items.append(dict(uid=uid,cid=cid,container=role,name=l["io.kubernetes.pod.name"],image=self.p["image"]))
            else:
                need(item["state"] in ("CONTAINER_EXITED","CONTAINER_CREATED"),"cri_unknown")
        return dict(items=items)

    def linux(self,api_uids=()):
        fs=self.open()
        items=[]
        for uid in sorted(self.uids.union(api_uids)):
            # An absent directory is admissible only after a genuine ENOENT.
            # A timeout, permissions error or unreadable child propagates.
            found=False
            for path in roots(uid):
                try:
                    children=fs.subdirs(path)
                except FileNotFoundError:
                    continue
                need(not found,"duplicate_scope")
                found=True
                parent=fs.inode(path)
                need(not fs.cat(path+"/cgroup.procs").strip(),"unbound_process")
                for name in children:
                    m=re.fullmatch(r"(?:cri-containerd-)?([a-f0-9]{64})(?:[.]scope)?",name)
                    need(m,"scope")
                    cid=m[1]
                    app=path+"/"+name
                    if cid not in self.cids:
                        # Only a verified Pod sandbox may be ignored.
                        sandbox=fs.crictl_inspectp(cid)["status"]
                        need(sandbox["id"]==cid and sandbox["metadata"]["uid"]==uid and
                             sandbox["metadata"]["namespace"]==self.p["namespace"],"unknown_cgroup")
                        continue
                    u,role=self.cids[cid]
                    need(u==uid,"wrong_uid")
                    if role=="trg31-gate":
                        continue
                    leaf=fs.inode(app)
                    need(not fs.subdirs(app),"nested_cgroup")
                    members=lambda:sorted(map(int,fs.cat(app+"/cgroup.procs").split()))
                    pids=members()
                    need(len(pids)<=128,"member_limit")
                    procs=[proc(fs,pid,app) for pid in pids]
                    need(pids==members() and leaf==fs.inode(app),"unstable_members")
                    if procs:
                        items.append(dict(uid=uid,cid=cid,pod_cgroup=parent,app_cgroup=leaf,procs=procs))
                need(parent==fs.inode(path) and sorted(fs.subdirs(path))==sorted(children),"scope_drift")
        return dict(items=items)
