# SPDX-License-Identifier: Apache-2.0
"""Qualification privée à portée unique. Aucune commande, ressource ou identité fournie par le Pod."""
from pathlib import Path
import re
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import kube as k
from kube import NS, NAME, SC, LOCAL, GROUP, UUID, Halt, key, need, serial, sha, probe, inventory, safety, pod
import receipt

SCHEMA="trg.aks.private-qualification/1"
G=safety.GIB
SIZE=("total","used","inodes","used_inodes")
ORDER=tuple(k.OBJECTS)
STEPS=ORDER+("expand",)


def check_nodes(api):
    nodes=api.listing("Node")
    ids=[]
    names=set()
    uids=set()
    providers=set()
    for node in nodes:
        md,sp=node["metadata"],node["spec"]
        info=node["status"]["nodeInfo"]
        tags=md["labels"]
        conditions={v["type"]:v["status"] for v in node["status"]["conditions"]}
        path="/subscriptions/"+api.approval["subscription_id"]+"/resourcegroups/"+GROUP+"-nodes"
        expect="azure://"+path+"/providers/microsoft.compute/virtualmachinescalesets/"
        need(re.fullmatch(re.escape(expect)+r"[a-z0-9-]+/virtualmachines/\d+",sp["providerID"].lower()) and
             not md.get("deletionTimestamp") and not sp.get("unschedulable") and tags["kubernetes.azure.com/agentpool"]=="system"
             and conditions["Ready"]=="True" and all(conditions[n]=="False" for n in ("DiskPressure","MemoryPressure","PIDPressure"))
             and info["kubeletVersion"]=="v"+api.identity["version"] and info["architecture"]=="amd64"
             and info["operatingSystem"]=="linux" and info["containerRuntimeVersion"].startswith("containerd://"),"nodes")
        names.add(key(md["name"]))
        uids.add(key(md["uid"]))
        providers.add(key(sp["providerID"]))
        ids.append(sha([md["uid"],md["name"],sp["providerID"],info["bootID"],info["containerRuntimeVersion"]]))
    need(len(ids)==len(set(ids))==len(names)==len(uids)==len(providers)==2,"two_nodes")
    api.node_names=names
    return sha(sorted(ids))


def inventory_state(api):
    api.verify_identity()
    nodes=check_nodes(api)
    spaces=api.listing("Namespace")
    expected=inventory.SYSTEM-{"aks-command"}
    ns={x["metadata"]["name"]:key(x["metadata"]["uid"]) for x in spaces
        if x["status"]["phase"]=="Active" and not x["metadata"].get("deletionTimestamp")}
    need(len(spaces)==len(expected) and set(ns)==expected and
         ns["kube-system"]==api.identity["system_uid_sha256"],"foreign_namespace")
    items={}
    for kind in inventory.KINDS:
        for x in api.listing(kind):
            md=x["metadata"]
            sp=x["spec"]
            if "jobTemplate" in sp:
                sp=sp["jobTemplate"]["spec"]
            container=sp.get("template",{}).get("spec",sp)
            uid=md["uid"]
            need(uid not in items and not md.get("deletionTimestamp"),"duplicate")
            items[uid]=dict(kind=kind,ns=md["namespace"],name=md["name"],uid=uid,
                owners=[o["uid"] for o in md.get("ownerReferences",[]) if o.get("controller") is True],
                ephemeral=len(container.get("ephemeralContainers",[])),
                images=[c["image"] for part in ("containers","initContainers") for c in container.get(part,[])])
    need(any(x["kind"]=="Pod" for x in items.values()) and all(inventory.native(x,items) for x in items.values()),
         "foreign_object")
    need(not api.listing("PersistentVolume") and not api.listing("PersistentVolumeClaim"),"busy_volume")
    classes=api.listing("StorageClass")
    need(all(re.fullmatch(r"default|managed(-csi)?(-premium)?|azurefile(-csi)?(-premium)?|azureblob-[a-z0-9-]+",
                          x["metadata"]["name"]) for x in classes),"foreign_class")
    drivers={x["metadata"]["name"]:x["metadata"]["uid"] for x in api.listing("CSIDriver")}
    need(inventory.DISK in drivers,"driver")
    failures=api.authorization()
    api.verify_identity()
    return dict(inventory_sha256=sha([api.identity,nodes,ns,items,drivers,sorted(sha(x["metadata"]["uid"]) for x in classes)]),
                nodes_sha256=nodes,auth_mismatches=failures,admission=dict(private_aks=True,two_ready=True,disk_csi=True,
                foreign_free=True,read_ok=True,bootstrap_ok=not failures,least_privilege=not failures))


def manifests(r):
    cfg=pod.values(r["config"])
    worker=Path(__file__).with_name("disk_worker.py").read_bytes()
    need(sha(worker)==r["worker_sha256"] and len(worker)<=16384,"worker_digest")
    run=pod.pod(cfg)
    spec=run["spec"]
    spec.update(serviceAccountName=k.SA,automountServiceAccountToken=False,enableServiceLinks=False,dnsPolicy="None",
                dnsConfig=dict(nameservers=["127.0.0.1"]))
    c=spec["containers"][0]
    c["command"]=["python3","-I","-B","-S","-c",worker.decode("utf-8")]
    c["env"].append(dict(name="POD_NAMESPACE",valueFrom=dict(fieldRef=dict(fieldPath="metadata.namespace"))))
    c["securityContext"]["privileged"]=False
    sa=next(pod.role_objects(True))
    sa["metadata"]["name"]=k.SA
    params=dict(skuName="StandardSSD_LRS",cachingMode="None",fsType="ext4")
    if r["disk_scope"]=="lab":
        probe.digest(r["csi_lab_authorization_sha256"])
        params["resourceGroup"]=GROUP
    else:
        need(r["disk_scope"]=="managed","disk_scope")
    sc=dict(apiVersion="storage.k8s.io/v1",kind="StorageClass",metadata=dict(name=SC),provisioner=inventory.DISK,
            parameters=params,reclaimPolicy="Retain",allowVolumeExpansion=True,volumeBindingMode="WaitForFirstConsumer")
    safety.valid_class(sc)
    namespace=dict(apiVersion="v1",kind="Namespace",metadata=dict(name=NS,labels={
        "pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/enforce-version":"v1.35"}))
    claim=dict(apiVersion="v1",kind="PersistentVolumeClaim",metadata=dict(namespace=NS,name=pod.PVC),
               spec=dict(accessModes=["ReadWriteOnce"],volumeMode="Filesystem",storageClassName=SC,
                         resources=dict(requests=dict(storage="128Gi"))))
    policy=dict(apiVersion="networking.k8s.io/v1",kind="NetworkPolicy",
                metadata=dict(name=k.OBJECTS["NetworkPolicy"][1],namespace=NS),
                spec=dict(podSelector={},policyTypes=["Ingress","Egress"]))
    objects=[namespace,policy,sa,sc,claim,run]
    for x in objects:
        x["metadata"].setdefault("labels",{}).update({"trg31.io/task":NAME,"trg31.io/campaign":GROUP[3:],
                                                       k.LABEL:r["session"]})
    return {x["kind"]:x for x in objects}


def subset(expected,observed):
    if type(expected) is dict:
        return type(observed) is dict and all(t in observed and subset(v,observed[t]) for t,v in expected.items())
    if type(expected) is list:
        return type(observed) is list and len(expected)==len(observed) and all(subset(x,y) for x,y in zip(expected,observed))
    return type(expected) is type(observed) and expected==observed


def owned(x,want,uid_hash=None,*,dry=False,expanded=False):
    md=x["metadata"]
    kind=want["kind"]
    if expanded and kind=="PersistentVolumeClaim":
        want=probe.decode(serial(want))
        want["spec"]["resources"]["requests"]["storage"]="256Gi"
    need(subset(want,x) and not md.get("deletionTimestamp") and not md.get("ownerReferences"),"identity_drift")
    if kind=="NetworkPolicy":
        need(x["spec"]["podSelector"]=={} and not x["spec"].get("ingress") and not x["spec"].get("egress"),"egress")
    if kind=="StorageClass":
        need(x["parameters"]==want["parameters"],"parameters")
    if kind=="ServiceAccount":
        need(not x.get("secrets") and not x.get("imagePullSecrets"),"account")
    if kind=="Pod":
        s=x["spec"]
        c=s["containers"][0]
        need(not any(s.get(n) for n in ("hostNetwork","hostIPC","hostPID","shareProcessNamespace","runtimeClassName",
             "initContainers","ephemeralContainers","imagePullSecrets","hostAliases","resourceClaims")) and
             not any(c.get(n) for n in ("args","envFrom","lifecycle","ports","stdin","tty","volumeDevices",
                                        "startupProbe","readinessProbe","livenessProbe")) and
             not c["securityContext"]["capabilities"].get("add") and
             c["securityContext"].get("procMount","Default")=="Default" and
             not any(f in c["securityContext"] for f in ("runAsUser","runAsGroup","runAsNonRoot","seccompProfile")) and
             c["volumeMounts"]==want["spec"]["containers"][0]["volumeMounts"] and
             s["volumes"]==want["spec"]["volumes"] and not s["securityContext"].get("sysctls"),"pod_privileges")
        for declared,found in zip(want["spec"]["containers"][0]["env"],c["env"]):
            if "value" in declared:
                need(declared==found,"env_drift")
            else:
                source=found["valueFrom"]
                need(set(found)=={"name","valueFrom"} and set(source)=={"fieldRef"} and
                     set(source["fieldRef"])<={"fieldPath","apiVersion"} and
                     source["fieldRef"].get("apiVersion","v1")=="v1","pod_source")
    if kind=="PersistentVolumeClaim":
        need(not any(x["spec"].get(f) for f in ("dataSource","dataSourceRef","selector","volumeAttributesClassName")),
             "claim_source")
    if dry:
        return None
    need(re.fullmatch(UUID,md["uid"]) and re.fullmatch("[0-9]{1,32}",md["resourceVersion"]),"uid")
    value=key(md["uid"])
    need(uid_hash is None or value==uid_hash,"replacement")
    return value


class Journal:
    """Le superviseur persiste chaque ligne sous CAS et confirme les deux copies avant retour."""
    def __init__(self,api,append):
        self.api,self.append=api,append
        self.rows=[]
        self.ids={}

    def write(self,kind,stage,**facts):
        self.api.remaining()
        item=dict(seq=len(self.rows)+1,session=self.api.identity["session"],scope_sha256=sha(self.api.identity),
                  previous=sha(self.rows[-1]) if self.rows else k.ZERO,kind=kind,stage=stage,
                  utc_ns=time.time_ns(),**facts)
        pin=sha(item)
        response=self.append(serial(item))
        need(response==[pin,pin],"checkpoint_not_durable")
        self.rows.append(item)

    def transfer(self,kind,body,send,verify):
        i=len(self.rows)//2
        need(len(self.rows)%2==0 and i<len(STEPS) and STEPS[i]==kind,"journal_order")
        self.write(kind,"intent",request_sha256=sha(body))
        need(self.api.intent is None,"pending_intent")
        self.api.intent=self.rows[-1]["request_sha256"]
        response=send()
        need(self.api.intent is None,"not_submitted")
        uid=verify(response)
        need(uid not in self.ids.values() or kind=="expand" and uid==self.ids["PersistentVolumeClaim"],"uid_collision")
        self.write(kind,"ack",uid_sha256=uid,response_sha256=sha(response))
        self.ids[kind]=uid
        return response


def fresh(api,inventory_bytes,now):
    need(type(inventory_bytes) in (tuple,list) and len(inventory_bytes)==2 and
         inventory_bytes[0]==inventory_bytes[1],"inventory_copies")
    raw=inventory_bytes[0]
    need(sha(raw)==probe.digest(api.approval["inventory_receipt_sha256"]),"inventory_pin")
    old=probe.decode(raw)
    need(serial(old)==raw,"inventory_encoding")
    pin=old.pop("result_sha256")
    need(pin==sha(old) and old["passed"] is True and old["schema"]==SCHEMA and old["mode"]=="inventory"
         and old["identity"]==api.identity and old["admission"]==now["admission"] and
         all(x is True for x in old["admission"].values()) and old["auth_mismatches"]==[]
         and 0<=time.time_ns()-old["end_utc_ns"]<3600*10**9
         and old["inventory_sha256"]==now["inventory_sha256"] and old["nodes_sha256"]==now["nodes_sha256"],
         "inventory_stale")
    return sha(raw)

def disk(api,objects,ids,phase,space):
    api.verify_identity()
    obj={}
    for kind in ORDER:
        item=api.get(k.REF[kind])
        owned(item,objects[kind],ids[kind],expanded=phase==256)
        obj[kind]=item
    sc,pvc=obj["StorageClass"],obj["PersistentVolumeClaim"]
    need(safety.claim_size(pvc)==phase,"capacity")
    pv=api.get(k.CORE+"persistentvolumes/"+pvc["spec"]["volumeName"])
    safety.mounted(pvc,pv,space)
    need(safety.capacity(pvc["status"]["capacity"]["storage"])==safety.capacity(pv["spec"]["capacity"]["storage"])==phase*G
         and key(obj["Pod"]["spec"]["nodeName"]) in api.node_names,"bound_capacity")
    disk_id=pv["spec"]["csi"]["volumeHandle"].lower()
    rg=GROUP if api.identity["disk_scope"]=="lab" else GROUP+"-nodes"
    disk_path="/subscriptions/"+api.approval["subscription_id"]+"/resourcegroups/"+rg+"/providers/microsoft.compute/disks/"
    need(re.fullmatch(re.escape(disk_path)+r"[a-z0-9._-]{1,80}",disk_id),"foreign_disk")
    need(obj["Namespace"]["status"]["phase"]=="Active" and re.fullmatch(UUID,pv["metadata"]["uid"]),"binding")
    anchor=[ids["StorageClass"],ids["PersistentVolumeClaim"],key(pv["metadata"]["uid"]),key(disk_id)]
    need(len(set(anchor))==4,"alias")
    return sc,pvc,anchor


def watch(api,objects,ids,phase,initial=None):
    until=time.monotonic()+(140 if phase=="before" else 545)
    while time.monotonic()<until:
        api.remaining()
        api.verify_identity()
        obj=api.get(k.REF["Pod"])
        owned(obj,objects["Pod"],ids["Pod"])
        status=obj["status"]
        state=status["phase"]
        need(state in ("Pending","Running","Succeeded"),"pod_failure")
        if state=="Pending":
            time.sleep(5)
            continue
        [c]=status["containerStatuses"]
        need(c["name"]=="collector" and c["restartCount"]==0 and
             c["imageID"].endswith("@"+api.approval["config"]["TRG_IMAGE"].split("@")[1]) and
             re.fullmatch("containerd://[a-f0-9]{64}",c["containerID"]),"runtime")
        if phase=="before" or state=="Succeeded":
            raw=api.get(k.LOG)
            if raw:
                need(raw.endswith(b"\n") and len(raw)<65536,"partial_log")
                entries=[probe.decode(v) for v in raw.splitlines()]
                live=api.get(k.REF["Pod"])
                owned(live,objects["Pod"],ids["Pod"])
                [still]=live["status"]["containerStatuses"]
                need(still["containerID"]==c["containerID"] and still["restartCount"]==0,"pod_replaced")
                link=sha([c["containerID"],c["imageID"],obj["spec"]["nodeName"]])
                if phase=="before":
                    need(state=="Running" and len(entries)==1 and entries[0]["phase"]=="before","before_required")
                    return entries[0],link
                need(c["state"]["terminated"]["exitCode"]==0 and len(entries)==3 and
                     [row["phase"] for row in entries]==["before","after","terminal"] and
                     initial==(entries[0],link),"terminal_log")
                return entries[1],entries[2]
        time.sleep(5)
    raise Halt("mount_timeout")


def observation(row,uid,size):
    need(row["pod_uid_sha256"]==uid and row["write_read_bytes"]==65536 and
         all(type(row[x]) is int and row[x]>=0 for x in (*SIZE,"mono","observed_utc_ns","io_ns")) and
         row["io_ns"]>0 and 9*size*G<=row["total"]*10<=10*size*G and
         row["inodes"]>0 and 5*row["used_inodes"]<3*row["inodes"] and 5*row["used"]<3*row["total"],
         "mount_observation")
    probe.digest(row["boot"])
    return {f:row[f] for f in SIZE}


def choose(row,cfg,before):
    size=128 if before else 256
    peak=int(cfg["TRG_PEAK_BPS"])
    largest=int(cfg["TRG_LARGEST_BYTES"])
    if before:
        peak=max(peak,((3*row["total"]+3)//4 + G//8 - row["used"] - largest + 3599)//3600)
        need(row["projection_bps"]==peak and peak>int(cfg["TRG_PEAK_BPS"]),"projection")
    choice=safety.policy(**{n:row[n] for n in SIZE},growth_bps=0,peak_bps=peak,
            largest_bytes=largest,pressure=False,healthy=True,active=False,budget_gib=256 if before else 0,current_gib=size)
    need(choice["mode"]==("resize" if before else "continue"),"decision")
    if before:
        need(choice["critical"] and choice["target_gib"]==256,"planned_growth")
    return choice


def compose(cfg,anchor,before,after,terminal):
    need(terminal["reader_process"] is True and before["mono"]<after["mono"] and
         before["boot"]==after["boot"] and before["pod_uid_sha256"]==after["pod_uid_sha256"],"restart")
    def view(row,size):
        space=observation(row,before["pod_uid_sha256"],size)
        return dict(passed=True,observed_utc_ns=row["observed_utc_ns"],nodes=2,disk_pressure=0,
                    pvc_uid_sha256=anchor[1],disk_key_sha256=anchor[3],driver=inventory.DISK,
                    storage_class=SC,sku_parameter="StandardSSD_LRS",access="ReadWriteOnce",
                    reclaim_policy="Retain",expandable=True,requested_gib=size,bound_gib=size,
                    arm_encryption="not_observed",write_read_bytes=row["write_read_bytes"],io_ns=row["io_ns"],**space)
    def action(row,size):
        return dict(sample_ns=row["observed_utc_ns"],boot=row["boot"],mono=row["mono"],growth_bps=0,
            used=row["used"],total=row["total"],claim=pod.PVC,pv_hash=anchor[3],current_gib=size,
            flush_read_ns=row["io_ns"],**choose(row,cfg,size==128))
    raw=dict(schema="trg.aks.buffer/1",passed=True,commit=cfg["TRG_COMMIT"],image_digest=cfg["TRG_IMAGE"].split("@")[1],
        before_ids=anchor,after_ids=anchor,pod_uid_sha256=before["pod_uid_sha256"],
        before=view(before,128),after=view(after,256),requested=dict(action(before,128),resize_requested_gib=256),
        expanded=dict(action(after,256),expanded_gib=256),pressure=terminal["pressure"],reader_process=terminal["reader_process"],
        start_utc_ns=before["observed_utc_ns"],end_utc_ns=terminal["end_utc_ns"],
        initial_peak_bps=int(cfg["TRG_PEAK_BPS"]),largest_bytes=int(cfg["TRG_LARGEST_BYTES"]),
        synthetic_peak_bps=before["projection_bps"],polls=terminal["polls"],
        elapsed_ms=(after["mono"]-before["mono"])//10**6)
    return raw,receipt.verify(raw)


def qualify(api,append,out):
    journal=Journal(api,append)
    objects=manifests(api.approval)
    api.remaining(1040)
    for kind in ORDER:
        for older in journal.ids:
            owned(api.get(k.REF[older]),objects[older],journal.ids[older])
        fixture=objects[kind]
        if kind=="Pod":
            api.remaining(925)
            need(check_nodes(api)==out["nodes_sha256"],"node_change")
        api.create(kind,fixture,dry=True)
        journal.transfer(kind,fixture,lambda:api.create(kind,fixture,dry=False),lambda value:owned(value,fixture))
    ids=journal.ids
    before,runtime=watch(api,objects,ids,"before")
    space=observation(before,ids["Pod"],128)
    need(check_nodes(api)==out["nodes_sha256"],"node_change")
    sc,pvc,anchor=disk(api,objects,ids,128,space)
    decision=choose(before,api.approval["config"],True)
    ops=safety.change_request(sc,pvc,decision,256,active=False)
    api.remaining(600)
    def confirm(row):
        uid=owned(row,objects["PersistentVolumeClaim"],ids["PersistentVolumeClaim"],expanded=True)
        need(row["spec"]["volumeName"]==pvc["spec"]["volumeName"] and safety.claim_size(row)==256,"patch_ack")
        return uid
    journal.transfer("expand",ops,lambda:api.expand(sc,pvc,decision),confirm)
    after,terminal=watch(api,objects,ids,"after",(before,runtime))
    post=observation(after,ids["Pod"],256)
    need(check_nodes(api)==out["nodes_sha256"],"node_change")
    _,_,final=disk(api,objects,ids,256,post)
    need(final==anchor,"disk_replacement")
    raw,summary=compose(api.approval["config"],anchor,before,after,terminal)
    import recipe
    recipe.safe_raw(raw)
    out.update(terminal=True,object_keys=ids,runtime_sha256=runtime,csi_raw=raw,csi=summary,receipt_sha256=sha(raw),
               checkpoints_sha256=sha(journal.rows),probe_sha256=sha([before,after,terminal]))


def recover(api,prefix):
    """Réconciliation entièrement en lecture. Ne réémet jamais une demande ambiguë."""
    need(api.approval["mode"]=="recover" and type(prefix) is list and 0<len(prefix)<=2*len(STEPS) and
         sha(prefix)==probe.digest(api.approval["journal_sha256"]),"recovery_seal")
    records={}
    objects=manifests(api.approval)
    for i,entry in enumerate(prefix):
        need(type(entry["utc_ns"]) is int and 0<entry["utc_ns"]<=time.time_ns() and
             (not i or entry["utc_ns"]>=prefix[i-1]["utc_ns"]),"journal_clock")
        need(entry["session"]==api.identity["session"] and entry["scope_sha256"]==sha(api.identity)
             and entry["seq"]==i+1 and entry["kind"]==STEPS[i//2] and
             entry["stage"]==("intent" if i%2==0 else "ack") and
             entry["previous"]==(sha(prefix[i-1]) if i else k.ZERO),"journal_chain")
        kind=entry["kind"]
        if i%2==0:
            probe.digest(entry["request_sha256"])
            if kind!="expand":
                need(entry["request_sha256"]==sha(objects[kind]),"recipe_drift")
        else:
            probe.digest(entry["response_sha256"])
            records[kind]=probe.digest(entry["uid_sha256"])
    api.verify_identity()
    if "expand" in records:
        need(records["expand"]==records["PersistentVolumeClaim"],"changed_claim")
    for kind in records:
        if kind!="expand":
            live=api.get(k.REF[kind])
            growing=kind=="PersistentVolumeClaim" and live["spec"]["resources"]["requests"]["storage"]=="256Gi"
            if kind=="PersistentVolumeClaim":
                need(growing==("expand" in records) or
                     (prefix[-1]["kind"]=="expand" and prefix[-1]["stage"]=="intent"),"unexpected_growth")
            owned(live,objects[kind],records[kind],expanded=growing)
    pending=prefix[-1]["kind"] if len(prefix)%2 else None
    observed=None
    if pending:
        kind="PersistentVolumeClaim" if pending=="expand" else pending
        live=api.get(k.REF[kind])
        expanded=pending=="expand" and live["spec"]["resources"]["requests"]["storage"]=="256Gi"
        observed=dict(uid_sha256=owned(live,objects[kind],records.get(kind),expanded=expanded),expanded=expanded)
    return dict(confirmed_uids=records,pending=pending,observation=observed,reissue=False)


def perform(api,*,append=None,copies=None,prefix=None):
    r=api.approval
    result=dict(schema=SCHEMA,mode=r["mode"],identity=api.identity,audit=api.audit,passed=False,
                approval_sha256=r["approval_sha256"],watchdog_sha256=r["watchdog_sha256"],
                admission_sha256=sha(r),started_utc_ns=time.time_ns(),external_stop_required=True,bindings_created=0)
    try:
        if r["mode"]=="recover":
            result["recovery"]=recover(api,prefix)
            result["reason"]="read_only_reconciliation"
        else:
            result.update(inventory_state(api))
            need(not result["auth_mismatches"],"permission_mismatch")
            if r["mode"]=="qualify":
                need(callable(append) and r["fresh_session"] is True and
                     probe.digest(r["initial_head"])==sha(["new",api.identity]),"exclusive_start")
                result["inventory_receipt_sha256"]=fresh(api,copies,result)
                qualify(api,append,result)
            api.verify_identity()
            result["passed"]=True
    except Halt as e:
        result["reason"]=str(e) if re.fullmatch("[a-z_]{1,64}",str(e)) else "halt"
    except Exception:
        result["reason"]="incomplete"
    result["end_utc_ns"]=time.time_ns()
    result["result_sha256"]=sha(result)
    return result


def from_supervisor(raw,external_sha256,ca_b64,check_lease,*,append=None,copies=None,prefix=None):
    """Entrée de production depuis la seule session privée approuvée."""
    need(type(raw) is bytes and 0<len(raw)<=65536 and sha(raw)==probe.digest(external_sha256),"supervisor_seal")
    decision=probe.decode(raw)
    need(serial(decision)==raw,"canonical")
    k.scope(decision)
    need(check_lease(decision["session"],decision["mode"]) is True,"guard")
    wire=k.Pinned(decision,ca_b64)
    api=k.API(decision,wire,check_lease)
    return perform(api,append=append,copies=copies,prefix=prefix)
