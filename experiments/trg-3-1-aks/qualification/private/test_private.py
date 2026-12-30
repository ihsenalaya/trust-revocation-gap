# SPDX-License-Identifier: Apache-2.0
"""Logiciel uniquement. Doubles du transport et du journal, sans réseau ni disque CSI."""
from copy import deepcopy
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parent))
import private_qualify as q
import kube as k
import recipe
from kube import sha,serial,key,probe
import disk_worker

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
T=probe.epoch("2026-12-30T12:00:00Z")
NS=10**9
G=2**30


def ident(i):
    return str(uuid.UUID(int=i))


def config(mode="inventory"):
    prior=dict(schema="trg.aks.path-check/1",scope="one-namespace-get",passed=True,review_sha256="b"*64,
               started_ns=(T-90)*NS,ended_ns=(T-60)*NS,observed_system_uid_sha256=key(ident(9)),
               approved_cluster_uid_sha256="e"*64)
    cfg=dict(TRG_GIB="128",TRG_APPROVED_MAX_GIB="256",TRG_ACR=k.ACR,TRG_COMMIT="a"*40,
             TRG_IMAGE=k.ACR+".azurecr.io/trg/buffer@sha256:"+"d"*64,TRG_LARGEST_BYTES="1048576",TRG_PEAK_BPS="1024")
    r=dict(schema="trg.aks.private-csi/1",mode=mode,campaign=k.GROUP[3:],subscription_id=ident(1),client_id=ident(2),
           session="1"*32,cluster_id="/subscriptions/"+ident(1)+"/resourceGroups/"+k.GROUP+
           "/providers/Microsoft.ContainerService/managedClusters/"+k.CLUSTER,disableRunCommand=True,
           private_cluster=True,local_accounts_disabled=True,disk_csi_enabled=True,disk_scope="managed",
           cluster_uid_sha256="e"*64,system_uid_sha256=key(ident(9)),version="1.35.10",review_sha256="b"*64,
           fqdn="fake"+probe.ZONE,api_ip=str(probe.NODES[8]),ca_sha256="d"*64,path_receipt=prior,
           worker_sha256=sha((HERE/"disk_worker.py").read_bytes()),approval_sha256="a"*64,watchdog_sha256="c"*64,
           rights_sha256="f"*64,private_path_sha256=sha(prior),issued_at="2026-12-30T11:59:50Z",
           deadline="2026-12-30T12:24:00Z",config=cfg,fresh_session=True)
    r["initial_head"]=sha(["new",k.scope(r)])
    return r


def namespace(name,i):
    return dict(apiVersion="v1",kind="Namespace",metadata=dict(name=name,uid=ident(i)),status=dict(phase="Active"))


def node(i):
    provider="azure:///subscriptions/"+ident(1)+"/resourceGroups/"+k.GROUP+"-nodes/providers/Microsoft.Compute/virtualMachineScaleSets/vm/virtualMachines/"+str(i)
    return dict(metadata=dict(uid=ident(100+i),name="node"+str(i),labels={"kubernetes.azure.com/agentpool":"system"}),
                spec=dict(providerID=provider),status=dict(nodeInfo=dict(bootID=ident(i+7),architecture="amd64",
                operatingSystem="linux",kubeletVersion="v1.35.10",containerRuntimeVersion="containerd://2.0.5"),
                conditions=[dict(type=t,status="True" if t=="Ready" else "False")
                            for t in ("Ready","DiskPressure","MemoryPressure","PIDPressure")]))


class Fake:
    def __init__(self):
        self.items={}
        self.calls=[]
        self.rows=[]
        self.grown=False
        self.excess=False
        self.lose=False
        self.stale=False
        self.system=namespace("kube-system",9)
        self.bound="pvc-"+ident(77)
        self.listing={"Node":[node(1),node(2)],
            "Namespace":[self.system,namespace("kube-public",7),namespace("kube-node-lease",8),namespace("default",10)],
            "CSIDriver":[dict(metadata=dict(name="disk.csi.azure.com",uid=ident(132)))]}
        spec=dict(containers=[dict(image="mcr.microsoft.com/oss/cilium:fixture")])
        self.listing["DaemonSet"]=[dict(metadata=dict(namespace="kube-system",name="cilium",uid=ident(50)),
                                       spec=dict(template=dict(spec=spec)))]
        self.listing["Pod"]=[dict(metadata=dict(namespace="kube-system",name="cilium-demo",uid=ident(51),
                                   ownerReferences=[dict(controller=True,uid=ident(50))]),spec=spec)]

    def checkpoint(self,payload):
        self.rows.append(probe.decode(payload))
        return [sha(payload),sha(payload)]

    def send(self,method,path,body):
        self.calls.append((method,path))
        if path==k.SYSTEM:
            return 200,serial(self.system)
        if path==k.AUTH:
            ok=next(v for v,item in k.checks() if k.review_body(item)==body)
            return 201,serial(dict(kind="SelfSubjectAccessReview",status=dict(allowed=self.excess or ok)))
        if path.endswith("?limit=250"):
            kind=next(kind for kind,p in k.LISTS.items() if path==p+"?limit=250")
            return 200,serial(dict(kind=kind+"List",items=self.listing.get(kind,[]),metadata={}))
        if method=="POST":
            kind=body["kind"]
            item=deepcopy(body)
            item["metadata"].update(uid=ident(200+q.ORDER.index(kind)),resourceVersion="1")
            if kind=="Namespace":
                item["status"]=dict(phase="Active")
            if kind=="PersistentVolumeClaim":
                item["spec"]["volumeName"]=self.bound
                item["status"]=dict(phase="Bound",capacity=dict(storage="128Gi"))
            if kind=="Pod":
                item["spec"]["nodeName"]="node1"
                item["status"]=dict(phase="Running",containerStatuses=[dict(name="collector",restartCount=0,
                      containerID="containerd://"+"a"*64,imageID=body["spec"]["containers"][0]["image"])])
            if "?" not in path:
                assert self.rows[-1]["kind"]==kind and self.rows[-1]["stage"]=="intent"
                self.items[k.REF[kind]]=item
            return 201,serial(item)
        if method=="PATCH":
            assert self.rows[-1]["kind"]=="expand" and self.rows[-1]["stage"]=="intent"
            self.grown=True
            pvc=self.items[path]
            assert body[0]["value"]==pvc["metadata"]["uid"] and body[1]["value"]=="1"
            pvc["metadata"]["resourceVersion"]="2"
            pvc["spec"]["resources"]["requests"]["storage"]="256Gi"
            pvc["status"]["capacity"]["storage"]="256Gi"
            state=self.items[k.REF["Pod"]]["status"]
            state["phase"]="Succeeded"
            state["containerStatuses"][0]["state"]=dict(terminated=dict(exitCode=0))
            if self.lose:
                raise TimeoutError()
            return 200,serial(pvc)
        if path in self.items:
            return 200,serial(self.items[path])
        if path==k.LOG:
            card=self.items[k.REF["Pod"]]["metadata"]["uid"]
            before=dict(phase="before",total=128*G,used=G,inodes=100,used_inodes=1,boot="1"*64,
                       mono=10*NS,observed_utc_ns=(T-20)*NS,write_read_bytes=65536,io_ns=4,
                       pod_uid_sha256=key(card))
            after=dict(before,phase="after",total=256*G,mono=20*NS,observed_utc_ns=(T-10)*NS)
            before["projection_bps"]=(96*G+G//8-G-1048576+3599)//3600
            pressure=dict(mode="protect",stop=dict(reason="capacity",active=True,at_ns=(T-8)*NS),
                          api_requests=0,total=256*G,used_real=G,used_injected=(85*256*G+99)//100,
                          incomplete="incomplete",producer_blocked=True)
            terminal=dict(phase="terminal",pressure=pressure,polls=2,reader_process=True,end_utc_ns=(T-6)*NS)
            return 200,b"".join(serial(row)+b"\n" for row in ([before,after,terminal] if self.grown else [before]))
        if path.endswith("/"+self.bound):
            disk="/subscriptions/"+ident(1)+"/resourceGroups/"+k.GROUP+("-other" if self.stale else "-nodes")+"/providers/Microsoft.Compute/disks/one"
            return 200,serial(dict(metadata=dict(uid=ident(88),name=self.bound),status=dict(phase="Bound"),
                spec=dict(claimRef=dict(namespace=k.NS,name=k.pod.PVC,uid=self.items[k.REF["PersistentVolumeClaim"]]["metadata"]["uid"]),
                persistentVolumeReclaimPolicy="Retain",storageClassName=k.SC,csi=dict(driver="disk.csi.azure.com",volumeHandle=disk),
                accessModes=["ReadWriteOnce"],volumeMode="Filesystem",capacity=dict(storage="256Gi" if self.grown else "128Gi"))))
        raise AssertionError("unapproved_request")


class Tests(unittest.TestCase):
    def setUp(self):
        for attr,value in (("time",T),("time_ns",T*NS)):
            swap=patch.object(k.time,attr,return_value=value)
            swap.start()
            self.addCleanup(swap.stop)
        self.fake=Fake()

    def api(self,r):
        return k.API(r,self.fake.send,lambda session,mode: True)

    def inputs(self):
        report=q.perform(self.api(config()))
        self.assertTrue(report["passed"],report.get("reason"))
        wire=serial(report)
        r=config("qualify")
        r["inventory_receipt_sha256"]=sha(wire)
        return self.api(r),[wire,wire]

    def test_scoped_endpoint(self):
        for field,bad in (("fqdn","unsafe.example"),("api_ip","127.0.0.1"),("system_uid_sha256","a"*64),
                          ("disableRunCommand",False),("disk_scope","elsewhere")):
            with self.assertRaises((k.Halt,probe.Refused)):
                self.api(dict(config(),**{field:bad}))
        self.assertFalse(self.fake.calls)

    def test_no_permissions_or_egress_for_worker(self):
        r=config()
        objs=q.manifests(r)
        self.assertEqual(list(objs),list(k.OBJECTS))
        self.assertFalse(any("Role" in kind for kind in objs))
        self.assertFalse(objs["Pod"]["spec"]["automountServiceAccountToken"])
        self.assertEqual(objs["ServiceAccount"]["metadata"]["name"],k.SA)
        self.assertNotEqual(k.SA,k.pod.SA)
        self.assertEqual(objs["Pod"]["spec"]["serviceAccountName"],k.SA)
        self.assertFalse(objs["ServiceAccount"]["automountServiceAccountToken"])
        changed=deepcopy(objs["Pod"])
        changed["spec"]["containers"][0]["env"][-1]["valueFrom"]["secretKeyRef"]={}
        self.assertRaises(k.Halt,q.owned,changed,objs["Pod"],dry=True)
        self.assertNotIn("resourceGroup",objs["StorageClass"]["parameters"])
        self.assertRaises(KeyError,q.manifests,dict(r,disk_scope="lab"))
        lab=q.manifests(dict(r,disk_scope="lab",csi_lab_authorization_sha256="b"*64))
        self.assertEqual(lab["StorageClass"]["parameters"]["resourceGroup"],k.GROUP)
        for kind,bad in (("Pod",dict(hostNetwork=True)),("Pod",dict(automountServiceAccountToken=True)),
                         ("NetworkPolicy",dict(egress=[{}]))):
            changed=deepcopy(objs[kind])
            changed["spec"].update(bad)
            self.assertRaises(k.Halt,q.owned,changed,objs[kind],dry=True)

    def test_denied_reads_and_broad_grant(self):
        api=self.api(config())
        for path in (k.LOCAL+"secrets",k.REF["Pod"]+"/exec","/api/v1/nodes/unknown/proxy"):
            self.assertRaises(k.Halt,api.get,path)
        self.assertFalse(self.fake.calls)
        self.fake.excess=True
        result=q.perform(api)
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"],"permission_mismatch")

    def test_no_claim_patch_on_disk_mismatch(self):
        api,copies=self.inputs()
        self.fake.stale=True
        result=q.perform(api,append=self.fake.checkpoint,copies=copies)
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"],"foreign_disk")
        self.assertFalse(self.fake.grown)

    def test_no_write_on_failed_seal(self):
        api,copies=self.inputs()
        result=q.perform(api,append=lambda raw:[sha(raw)],copies=copies)
        self.assertFalse(result["passed"])
        self.assertFalse(self.fake.items)

    def test_inventory_must_match_twice(self):
        api,copies=self.inputs()
        result=q.perform(api,append=self.fake.checkpoint,copies=[copies[0],b"modified"])
        self.assertFalse(result["passed"])
        self.assertFalse(self.fake.items)
        self.assertFalse(self.fake.rows)

    def test_ack_loss_then_observation_only(self):
        api,copies=self.inputs()
        self.fake.lose=True
        result=q.perform(api,append=self.fake.checkpoint,copies=copies)
        self.assertFalse(result["passed"])
        self.assertEqual(len(self.fake.rows),13)
        recovery=self.api(dict(config("recover"),journal_sha256=sha(self.fake.rows)))
        start=len(self.fake.calls)
        again=q.perform(recovery,prefix=self.fake.rows)
        self.assertFalse(again["passed"])
        self.assertTrue(again["recovery"]["observation"]["expanded"])
        self.assertFalse(again["recovery"]["reissue"])
        self.assertTrue(all(m=="GET" for m,p in self.fake.calls[start:]))
        self.assertEqual(sum(m=="PATCH" for m,p in self.fake.calls),1)
        self.fake.rows[-1]["previous"]="0"*64
        self.assertRaises(k.Halt,q.recover,recovery,self.fake.rows)

    def test_single_patch_and_real_verifier(self):
        api,copies=self.inputs()
        result=q.perform(api,append=self.fake.checkpoint,copies=copies)
        self.assertTrue(result["passed"],result.get("reason"))
        self.assertEqual(result["bindings_created"],0)
        self.assertEqual(result["csi"],recipe.receipt.verify(result["csi_raw"]))
        self.assertEqual(len(self.fake.rows),14)
        self.assertEqual(sum(m=="PATCH" for m,p in self.fake.calls),1)
        self.assertFalse(any(m=="DELETE" or "runCommand" in p for m,p in self.fake.calls))

    def test_expires_and_invalid_bootstrap(self):
        bad=dict(config(),deadline="2026-12-30T12:00:00Z")
        self.assertRaises(k.Halt,self.api,bad)
        self.assertRaises(k.Halt,k.API,config(),self.fake.send,lambda *a:False)
        self.assertRaises(k.Halt,q.from_supervisor,serial(config()),"d"*64,"",lambda *a:True)
        self.assertFalse(self.fake.calls)

    def test_server_dry_run_without_seal(self):
        api=self.api(config("qualify"))
        ns=q.manifests(api.approval)["Namespace"]
        api.create("Namespace",ns,dry=True)
        self.assertRaises(k.Halt,api.create,"Namespace",ns,dry=False)
        self.assertFalse(self.fake.items)

    def test_duplicate_identity_or_trainee_node(self):
        pair=self.fake.listing["Node"]
        pair[1]["metadata"]["uid"]=pair[0]["metadata"]["uid"]
        self.assertRaises(k.Halt,q.check_nodes,self.api(config()))
        self.assertFalse(self.fake.items)

    def test_changed_capacity(self):
        api,copies=self.inputs()
        def bad(method,path,body):
            code,raw=self.fake.send(method,path,body)
            if path.endswith("/"+self.fake.bound):
                item=probe.decode(raw)
                item["spec"]["capacity"]["storage"]="512Gi"
                raw=serial(item)
            return code,raw
        api.call=bad
        result=q.perform(api,append=self.fake.checkpoint,copies=copies)
        self.assertFalse(result["passed"])
        self.assertEqual(result["reason"],"bound_capacity")
        self.assertFalse(self.fake.grown)

    def test_execution_with_explicit_failures(self):
        # Expose un éventuel point de rupture de cette fixture sans le masquer dans perform.
        api,copies=self.inputs()
        snapshot=q.inventory_state(api)
        q.fresh(api,copies,snapshot)
        q.qualify(api,self.fake.checkpoint,snapshot)
        self.assertEqual(snapshot["checkpoints_sha256"],sha(self.fake.rows))
        self.assertEqual(snapshot["csi"]["elapsed_ms"],10_000)
        self.assertEqual(disk_worker.qualify.projection(
            dict(total=128*G,used=G,inodes=100,used_inodes=1),1048576,1024),
            snapshot["csi_raw"]["synthetic_peak_bps"])

    def test_replay_and_corrupted_report(self):
        api,copies=self.inputs()
        report=q.perform(api,append=self.fake.checkpoint,copies=copies)
        self.assertTrue(report["passed"],report.get("reason"))
        wire=serial(report)
        def verify(raw,rows):
            return replay.verify(api.approval,copies,[raw,raw],sha(raw),rows)
        self.assertEqual(verify(wire,self.fake.rows),report["csi"])
        self.assertRaises(k.Halt,verify,wire,self.fake.rows[:-1])
        for change in ("log","receipt","duplicate"):
            altered=deepcopy(report)
            if change=="log":
                next(a for a in altered["audit"] if a["route_sha256"]==sha(k.LOG))["output_sha256"]="9"*64
            elif change=="receipt":
                altered["csi"]["elapsed_ms"]+=1
            else:
                altered["audit"].insert(-1,next(a for a in altered["audit"] if a["method"]=="PATCH"))
            del altered["result_sha256"]
            altered["result_sha256"]=sha(altered)
            self.assertRaises(k.Halt,verify,serial(altered),self.fake.rows)

    def test_preflight_safety(self):
        r=config("qualify")
        api=self.api(r)
        bad=q.manifests(r)["Pod"]
        bad["spec"]["containers"][0]["command"]=["other"]
        self.assertRaises(k.Halt,api.create,"Pod",bad,dry=True)
        self.assertFalse(any(m=="POST" for m,p in self.fake.calls))
        self.assertRaises(k.Halt,api._exchange,"PATCH",k.REF["PersistentVolumeClaim"],[],200)
        self.assertRaises(k.Halt,api._exchange,"DELETE",k.REF["Pod"],None,200)


if __name__=="__main__":
    with patch.object(socket,"socket",side_effect=AssertionError("network_disabled")):
        unittest.main()
