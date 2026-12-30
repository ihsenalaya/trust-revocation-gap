# SPDX-License-Identifier: Apache-2.0
"""API AKS privée. Périmètre figé et transport injectable pour les tests."""
from pathlib import Path
import re
import sys
import time

BASE=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(BASE/k) for k in ("networkpath","qualification","bufferimage","storage")]
import probe
import inventory
from aks import CLUSTER, GROUP, UUID, Halt, key, need, serial, sha
import pod
import safety

NS=inventory.NS
NAME=inventory.NAME
SC=inventory.SC
SA="trg-buffer-isolated"
CORE="/api/v1/"
APP="/apis/apps/v1/"
BATCH="/apis/batch/v1/"
ST="/apis/storage.k8s.io/v1/"
NET="/apis/networking.k8s.io/v1/"
AUTH="/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
SYSTEM=CORE+"namespaces/kube-system"
LOCAL=CORE+"namespaces/"+NS+"/"
OBJECTS={
    "Namespace":(CORE+"namespaces",NS),
    "NetworkPolicy":(NET+"namespaces/"+NS+"/networkpolicies","trg-qualification-closed"),
    "ServiceAccount":(LOCAL+"serviceaccounts",SA),
    "StorageClass":(ST+"storageclasses",SC),
    "PersistentVolumeClaim":(LOCAL+"persistentvolumeclaims",pod.PVC),
    "Pod":(LOCAL+"pods",NAME),
}
REF={kind:path+"/"+name for kind,(path,name) in OBJECTS.items()}
LOG=REF["Pod"]+"/log?container=collector&limitBytes=65537"
LISTS={
    "Namespace":CORE+"namespaces", "Node":CORE+"nodes", "StorageClass":ST+"storageclasses",
    "CSIDriver":ST+"csidrivers", "PersistentVolume":CORE+"persistentvolumes",
    "PersistentVolumeClaim":CORE+"persistentvolumeclaims","Pod":CORE+"pods",
    "ReplicationController":CORE+"replicationcontrollers","Deployment":APP+"deployments",
    "DaemonSet":APP+"daemonsets","ReplicaSet":APP+"replicasets","StatefulSet":APP+"statefulsets",
    "Job":BATCH+"jobs","CronJob":BATCH+"cronjobs",
}
ACR="trg31img19d3b7b261229"
END=probe.epoch("2027-01-05T22:00:00Z")
LABEL="trg31.io/session"
ZERO="0"*64


def scope(approval):
    r=approval
    need(r["schema"]=="trg.aks.private-csi/1" and r["campaign"]==GROUP[3:] and
         r["mode"] in ("inventory","qualify","recover"),"scope")
    sub=r["subscription_id"]
    need(re.fullmatch(UUID,sub) and sub.strip("0-") and re.fullmatch(UUID,r["client_id"]) and r["client_id"].strip("0-") and
         re.fullmatch("[a-f0-9]{32}",r["session"]) and r["session"]!="0"*32,"identity")
    expected="/subscriptions/"+sub+"/resourceGroups/"+GROUP+"/providers/Microsoft.ContainerService/managedClusters/"+CLUSTER
    need(r["cluster_id"].lower()==expected.lower() and r["disableRunCommand"] is True and
         r["private_cluster"] is True and r["local_accounts_disabled"] is True and
         r["disk_csi_enabled"] is True and r["disk_scope"] in ("managed","lab") and r["version"]=="1.35.10",
         "cluster_scope")
    for field in ("cluster_uid_sha256","system_uid_sha256","review_sha256","ca_sha256",
                  "private_path_sha256","worker_sha256","approval_sha256","watchdog_sha256","rights_sha256"):
        probe.digest(r[field])
    if r["disk_scope"]=="lab":
        probe.digest(r["csi_lab_authorization_sha256"])
    probe.endpoint(r["fqdn"],r["api_ip"])
    prior=r["path_receipt"]
    need(sha(prior)==r["private_path_sha256"] and prior["schema"]=="trg.aks.path-check/1" and
         prior["passed"] is True and prior["scope"]=="one-namespace-get" and
         prior["review_sha256"]==r["review_sha256"] and prior["approved_cluster_uid_sha256"]==r["cluster_uid_sha256"]
         and prior["observed_system_uid_sha256"]==r["system_uid_sha256"],"path_receipt")
    now=time.time_ns()
    need(prior["started_ns"]<=prior["ended_ns"]<=now and now-prior["ended_ns"]<=3600*10**9 and
         0<=now//10**9-probe.epoch(r["issued_at"])<=900 and
         now//10**9<probe.epoch(r["deadline"])<=END,"approval_expired")
    need(r["config"]["TRG_ACR"]==ACR and not r["config"]["TRG_IMAGE"].endswith(":"+ZERO),"image")
    cfg=pod.values(r["config"])
    return dict(cluster_uid_sha256=r["cluster_uid_sha256"],system_uid_sha256=r["system_uid_sha256"],
                cluster_sha256=key(expected),node_group_sha256=key(GROUP+"-nodes"),version=r["version"],
                session=r["session"],authority_sha256=sha([r["client_id"],r["rights_sha256"],r["review_sha256"],
                     r.get("csi_lab_authorization_sha256")]),worker_sha256=r["worker_sha256"],config_sha256=sha(cfg),
                disk_scope=r["disk_scope"],endpoint_sha256=sha([r["api_ip"],r["fqdn"],r["ca_sha256"]]))


class Pinned:
    """Uniquement SNI privé et IP épinglée. Aucun jeton fourni par la charge."""
    def __init__(self,r,ca_b64):
        scope(r)
        self.name,self.ip,self.client=r["fqdn"],r["api_ip"],r["client_id"]
        self.ca=probe.pem(ca_b64,r["ca_sha256"])
        probe.resolve(self.name,self.ip)
        self.renew=0

    def __call__(self,method,path,body):
        if time.monotonic()>=self.renew:
            self.token=probe.identity(self.client)
            self.renew=time.monotonic()+15
        conn=probe.Pinned(self.name,self.ip,self.ca)
        kind="application/json-patch+json" if method=="PATCH" else "application/json"
        headers={"Authorization":"Bearer "+self.token,"Accept":"*/*" if path==LOG else "application/json",
                 "Content-Type":kind,"Accept-Encoding":"identity"}
        try:
            conn.request(method,path,body=None if body is None else serial(body),headers=headers)
            res=conn.getresponse()
            limit=65536 if path==LOG else 16*1024**2
            raw=res.read(limit+1)
            need(len(raw)<=limit and not res.getheader("Content-Encoding") and
                 int(res.getheader("Content-Length",len(raw)))==len(raw),"transport")
            if path!=LOG:
                need(res.getheader("Content-Type","").split(";")[0]=="application/json","type")
            return res.status,raw
        finally:
            conn.close()


def checks():
    # Création précise. Aucun verbe de modification de RBAC n'est demandé.
    for name,(path,ref) in OBJECTS.items():
        group="storage.k8s.io" if path.startswith(ST) else "networking.k8s.io" if path.startswith(NET) else ""
        ns=NS if "/namespaces/" in path else None
        for verb in ("get","create"):
            yield True,attrs(verb,path.split("/")[-1],ns,ref if verb=="get" else None,group)
    yield True,attrs("patch","persistentvolumeclaims",NS,pod.PVC)
    yield True,attrs("get","pods",NS,NAME,sub="log")
    yield True,attrs("get","persistentvolumes")
    for v,resource,ns,name,group,sub in (
        ("get","secrets",NS,None,"",None),("create","pods",NS,NAME,"","exec"),
        ("delete","persistentvolumeclaims",NS,pod.PVC,"",None),("delete","persistentvolumes",None,None,"",None),
        ("delete","namespaces",None,NS,"",None),("patch","nodes",None,None,"",None),
        ("patch","pods",NS,NAME,"",None),("create","serviceaccounts",NS,None,"","token"),
        ("create","pods","default",None,"",None),("create","rolebindings",NS,None,"rbac.authorization.k8s.io",None),
        ("create","clusterrolebindings",None,None,"rbac.authorization.k8s.io",None),
        ("bind","clusterroles",None,"cluster-admin","rbac.authorization.k8s.io",None),
        ("escalate","clusterroles",None,None,"rbac.authorization.k8s.io",None)):
        yield False,attrs(v,resource,ns,name,group,sub)


def attrs(verb,resource,namespace=None,name=None,group="",sub=None):
    data=dict(verb=verb,resource=resource,group=group,namespace=namespace,name=name,subresource=sub)
    return {k:v for k,v in data.items() if v is not None}


def review_body(item):
    return dict(apiVersion="authorization.k8s.io/v1",kind="SelfSubjectAccessReview",spec=dict(resourceAttributes=item))


class API:
    def __init__(self,approval,call,check_lease):
        self.approval=approval
        self.identity=scope(approval)
        self.call,self.lease=call,check_lease
        self.limit=probe.epoch(approval["deadline"])
        self.until=time.monotonic()+min(1500,self.limit-time.time())
        self.audit=[]
        self.used=set()
        self.dry_valid=set()
        self.intent=None
        self.creatable={}
        if approval["mode"]=="qualify":
            from private_qualify import manifests
            self.creatable={OBJECTS[k][0]:sha(v) for k,v in manifests(approval).items()}
        self.remaining()

    def remaining(self,margin=25):
        need(time.time()+margin<self.limit and time.monotonic()+margin<self.until and
             self.lease(self.approval["session"],self.approval["mode"]) is True,"guard")

    def get(self,path):
        need(path in (SYSTEM,LOG,*REF.values()) or path in (k+"?limit=250" for k in LISTS.values()) or
             re.fullmatch(CORE+"persistentvolumes/pvc-"+UUID,path),"read_scope")
        return self._exchange("GET",path,None,200)

    def verify_identity(self):
        need(probe.inspect_namespace(self.get(SYSTEM))==self.identity["system_uid_sha256"],"system_identity")

    def listing(self,kind):
        data=self.get(LISTS[kind]+"?limit=250")
        need(data["kind"]==kind+"List" and not data["metadata"].get("continue") and
             type(data["items"]) is list and len(data["items"])<=250,"incomplete_list")
        return data["items"]

    def authorization(self):
        mismatches=[]
        for i,(wanted,test) in enumerate(checks()):
            answer=self._exchange("POST",AUTH,review_body(test),201)
            s=answer["status"]
            need(answer["kind"]=="SelfSubjectAccessReview" and type(s["allowed"]) is bool
                 and not s.get("evaluationError") and not (s["allowed"] and s.get("denied")),"authorization_unknown")
            if s["allowed"]!=wanted:
                mismatches.append(i)
        return mismatches

    def create(self,kind,fixture,*,dry):
        path,name=OBJECTS[kind]
        need(self.approval["mode"]=="qualify" and fixture["metadata"]["name"]==name and fixture["kind"]==kind,
             "create_scope")
        self.verify_identity()
        value=self._exchange("POST",path+("?dryRun=All" if dry else ""),fixture,201)
        if dry:
            from private_qualify import owned
            owned(value,fixture,dry=True)
            self.dry_valid.add(path)
        return value

    def expand(self,sc,pvc,decision):
        need(self.approval["mode"]=="qualify" and safety.claim_size(pvc)==128 and
             pvc["metadata"]["name"]==pod.PVC and decision["target_gib"]==256,"patch_scope")
        self.verify_identity()
        body=safety.change_request(sc,pvc,decision,256,active=False)
        return self._exchange("PATCH",REF["PersistentVolumeClaim"],body,200)

    def _exchange(self,method,path,body,status):
        self.remaining()
        need(len(self.audit)<1500 and (method=="GET" or
             method=="POST" and path==AUTH and self.approval["mode"]!="recover" or
             self.approval["mode"]=="qualify" and (method=="POST" and
             path in [p+q for p,n in OBJECTS.values() for q in ("","?dryRun=All")] or
             method=="PATCH" and path==REF["PersistentVolumeClaim"])),"operation")
        if method=="GET":
            need(body is None and (path in (SYSTEM,LOG,*REF.values()) or
                path in (k+"?limit=250" for k in LISTS.values()) or
                re.fullmatch(CORE+"persistentvolumes/pvc-"+UUID,path)),"get_only")
        elif path==AUTH:
            need(any(serial(body)==serial(review_body(x)) for _,x in checks()),"ssar_only")
        else:
            need((method,path) not in self.used,"no_resubmit")
            if method=="POST":
                need(self.creatable.get(path.split("?")[0])==sha(body),"object_not_pinned")
                need("?" in path or path in self.dry_valid,"dry_run")
            else:
                tests=[("test","/metadata/uid"),("test","/metadata/resourceVersion"),
                       ("test","/spec/resources/requests/storage"),("replace","/spec/resources/requests/storage")]
                need(type(body) is list and len(body)==4 and
                     all(set(row)=={"op","path","value"} and (row["op"],row["path"])==expected
                         for row,expected in zip(body,tests)) and re.fullmatch(UUID,body[0]["value"])
                     and re.fullmatch("[0-9]{1,32}",body[1]["value"]) and body[2]["value"]=="128Gi"
                     and body[3]["value"]=="256Gi","only_resize")
            if "?" not in path:
                need(self.intent==sha(body),"journal_intent")
                self.intent=None
            self.used.add((method,path))
        item=dict(request_sha256=sha([method,path,body]),method=method,route_sha256=sha(path),
                  body_sha256=sha(body),submitted_utc_ns=time.time_ns(),complete=False)
        self.audit.append(item)
        code,raw=self.call(method,path,body)
        need(type(raw) is bytes and len(raw)<=16*1024**2,"response")
        item.update(status=code,output_sha256=sha(raw),result_utc_ns=time.time_ns(),complete=True)
        need(code==status,"http_status")
        self.remaining()
        if path==LOG:
            return raw
        result=probe.decode(raw)
        item["reply_sha256"]=sha(result)
        return result
