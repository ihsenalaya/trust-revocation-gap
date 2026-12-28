"""P2 unit tests. Network tests use only a local ephemeral IPv4 loopback server."""
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import p2


def sha(buf):
    return "sha256:"+hashlib.sha256(buf).hexdigest()


PARAMS=dict(namespace="trg-example",campaign="trg-example",attempt="p2-synthetic-001",
            target_ref="example.invalid/python@"+sha(b"target"),
            other_ref="example.invalid/python@"+sha(b"other"),
            target_node="worker01",service_account="trg-synthetic")


def objects():
    spec=p2.manifests(**PARAMS)
    _,deploy,witness,ata=copy.deepcopy(spec)
    def own(obj):
        return [dict(controller=True,uid=obj["metadata"]["uid"],
                     name=obj["metadata"]["name"],kind=obj["kind"])]
    def listing(kind, *items):
        return dict(kind=kind+"List",items=list(items),metadata=dict(resourceVersion="12"))
    deploy["metadata"]["uid"]="dep-uid"
    ata["metadata"]["uid"]="ata-uid"
    ns=PARAMS["namespace"]
    rs=dict(kind="ReplicaSet",metadata=dict(namespace=ns,uid="rs-uid",
            name="target-rs",ownerReferences=own(deploy)))
    client=p2.manifests(**PARAMS,client_node="worker02",
                         endpoints=("192.0.2.1","uid1","192.0.2.2","uid2"))[0]
    def pod(template, idx):
        obj=copy.deepcopy(template)
        obj["kind"]="Pod"
        obj["metadata"].update(uid=f"uid{idx}",namespace=ns,ownerReferences=own(rs))
        obj["spec"]["nodeName"]="node2" if idx==3 else "node1"
        container=obj["spec"]["containers"][0]
        cs=dict(name=container["name"],ready=True,state={"running":{}},restartCount=0,
                containerID=f"container-{idx}",imageID=container["image"])
        obj.update(status=dict(phase="Running",containerStatuses=[cs],podIP=f"192.0.2.{idx}"))
        return obj
    pods=listing("Pod",pod(deploy["spec"]["template"],1),
                 pod(witness["spec"]["template"],2),pod(client,3))
    policy=dict(kind="NetworkPolicy",
                metadata=dict(uid="np-uid",namespace=ns,
                              name="trustgap-quarantine-"+deploy["metadata"]["name"]),
                spec=dict(policyTypes=["Ingress","Egress"],
                          podSelector=dict(matchLabels={p2.QUARANTINE:"true"})))
    snapshot=dict(expected=spec,target=deploy,rs=rs,ata=ata,pods=pods,
                  policies=listing("NetworkPolicy"),active=False)
    return snapshot,policy


def observations():
    initial=p2.inspect_snapshot(**objects()[0])
    ids=initial["identities"]
    t0=3*p2.NS
    rows=[]
    verdicts=[]
    policy=dict(uid="np-uid",creation_ns=[t0+1,t0+2])
    for seq in range(24):
        start=t0+(seq-8)*p2.INTERVAL+10_000_000
        for flow in ("target","witness","target_health","witness_health"):
            health=flow.endswith("_health")
            dest=ids[flow.split("_")[0]]
            observer=dest if health else ids["client"]
            timeout=(8 <= seq < 16 and flow=="target")
            end=start+(p2.TIMEOUT if timeout else 1_000_000)
            row=dict(schema="p2/1",event_id=f"{flow}-{seq}",campaign="synthetic-p2",
                     attempt="p2-synthetic-001",node=observer["node"],observer_uid=observer["uid"],
                     source_ip="127.0.0.1" if health else observer["ip"],source_port=12000+seq,
                     dest_ip="127.0.0.1" if health else dest["ip"],dest_uid=dest["uid"],
                     dest_port=p2.PORT,seq=seq,flow=flow,timeout_ns=p2.TIMEOUT,
                     start_utc_ns=start,end_utc_ns=end,start_mono_ns=start+123,
                     end_mono_ns=end+123,utc_resolution_ns=100,monotonic_resolution_ns=10,
                     status="TIMEOUT" if timeout else "OK",rc=5 if timeout else 0,
                     error="connect_timeout" if timeout else None,http=None if timeout else 200)
            rows.append(row)
            if timeout:
                verdicts.append(dict(source_uid=observer["uid"],source_ip=observer["ip"],
                                     source_port=row["source_port"],dest_ip=dest["ip"],dest_uid=dest["uid"],
                                     dest_port=p2.PORT,protocol="TCP",direction="INGRESS",
                                     utc_ns=[start+1000,start+2000],verdict="DROPPED",
                                     reason="POLICY_DENIED",policy_uid=policy["uid"],
                                     raw_event_id=f"synthetic-verdict-{seq}"))
    return dict(rows=rows,arm="quarantine",initial=initial,t0=[t0,t0],policy=policy,
                offsets={"node1":[-10,10],"node2":[-10,10]},verdicts=verdicts,
                horizon_ns=2*p2.NS,removal_ns=[t0+2*p2.NS,t0+2*p2.NS])


class PlanTests(unittest.TestCase):
    def test_schedule(self):
        plan=p2.plan()
        self.assertEqual(len(plan),40)
        self.assertEqual(plan,p2.plan())
        self.assertNotEqual(plan,p2.plan(42))
        self.assertEqual(Counter((r["placement"],r["arm"]) for r in plan),
                         {(x,y):n for x in ("intra","inter") for y,n in (("control",5),("quarantine",15))})
        for i in range(10):
            block=plan[4*i:4*i+4]
            self.assertEqual(sum(r["arm"]=="control" for r in block),1)
            self.assertEqual(sum(r["placement"]=="inter" for r in block),2)
        self.assertTrue(all(r["placement"]=="intra" for r in p2.plan(42,False)))

    def test_manifest_validation(self):
        for changed in ({"namespace":"default"},{"other_ref":PARAMS["target_ref"]},
                        {"target_ref":"busybox:latest"},{"service_account":"default"}):
            with self.assertRaises(ValueError):
                p2.manifests(**{**PARAMS,**changed})
        cm,target,witness,ata=p2.manifests(**PARAMS)
        self.assertTrue(cm["immutable"])
        self.assertEqual(ata["spec"]["artifactRef"],target["spec"]["template"]["spec"]["containers"][0]["image"])
        self.assertEqual(ata["spec"]["sources"][0]["type"],"ControlledEvidence")
        self.assertNotEqual(target["spec"]["selector"],witness["spec"]["selector"])
        self.assertFalse(target["spec"]["template"]["spec"]["automountServiceAccountToken"])

    def test_signed_link_structure(self):
        # Structure-only tests. The signed TRG source is tested separately.
        ata=objects()[0]["ata"]
        ata["metadata"]["generation"]=1
        ata["status"]=dict(trustState="TRUSTED",observedGeneration=1,
            sourceStates=[dict(state="TRUSTED",type="ControlledEvidence",
                               observed=True,lastCheckedAt="2026-01-01T00:00:00Z")])
        ref=ata["spec"]["artifactRef"]
        record=dict(signing_key_b64="synthetic",payload_sha256="example",
                    statement=dict(status="trusted",version=1,subject=ref))
        event=dict(method="GET",route="get",subject=ref,status="OK",returncode=0,
                   http_code=200,error=None,event_id="read-1",record=record,
                   campaign="synthetic",attempt="unit")
        validate=mock.Mock(return_value=True)
        args=(ata,event,"synthetic",validate)
        initial=p2.signed_link(*args,phase="before")
        validate.assert_called_once_with(record)
        event.update(event_id="read-2")
        p2.signed_link(*args,phase="control",initial=initial)
        ata["status"].update(trustState="REVOKED",currentEnforcementAction="quarantine")
        ata["status"]["sourceStates"][0]["state"]="REVOKED"
        record["statement"].update(status="revoked",version=2)
        p2.signed_link(*args,phase="quarantine",initial=initial)
        record["statement"]["version"]=1
        with self.assertRaisesRegex(ValueError,"version change"):
            p2.signed_link(*args,phase="quarantine",initial=initial)
        record["statement"]["subject"]=PARAMS["other_ref"]
        with self.assertRaisesRegex(ValueError,"subject"):
            p2.signed_link(*args,phase="quarantine",initial=initial)
        validate.return_value=False
        with self.assertRaisesRegex(ValueError,"signature"):
            p2.signed_link(*args,phase="quarantine",initial=initial)

    def test_oci_identity(self):
        doc=json.dumps(dict(schemaVersion=2,layers=[],config={"digest":sha(b"config")})).encode()
        idx=json.dumps(dict(schemaVersion=2,manifests=[dict(digest=sha(doc),size=len(doc),
                        platform=dict(os="linux",architecture="amd64"))])).encode()
        ref="example.invalid/python@"+sha(idx)
        ok=p2.verify_image(ref,"containerd://"+sha(doc),doc,index=idx)
        self.assertEqual(ok["manifest_digest"],sha(doc))
        p2.verify_image("example.invalid/python@"+sha(doc),sha(b"config"),doc)
        for args in (dict(index=None),dict(index=idx,platform=("linux","arm64","")),dict(index=idx+b"\n")):
            with self.assertRaises(ValueError):
                p2.verify_image(ref,sha(doc),doc,**args)
        with self.assertRaises(ValueError):
            p2.verify_image(ref,sha(idx),doc,index=idx)

    def test_scope_and_withdrawal(self):
        snap,np=objects()
        init=p2.inspect_snapshot(**snap)
        self.assertEqual(init["placement"],"inter")
        snap.update(previous=init,active=True)
        snap["policies"]["items"].append(np)
        target,witness,client=snap["pods"]["items"]
        target["metadata"]["labels"][p2.QUARANTINE]="true"
        active=p2.inspect_snapshot(**snap)
        witness["metadata"]["labels"][p2.QUARANTINE]="true"
        with self.assertRaisesRegex(ValueError,"label set"):
            p2.inspect_snapshot(**snap)
        del witness["metadata"]["labels"][p2.QUARANTINE]
        np["spec"]["ingress"]=[{}]
        with self.assertRaisesRegex(ValueError,"policy mismatch"):
            p2.inspect_snapshot(**snap)
        snap["policies"]["items"]=[]
        snap.update(previous=active,active=False,withdrawn=True)
        p2.inspect_snapshot(**snap)
        target["status"]["podIP"]="198.51.100.4"
        with self.assertRaisesRegex(ValueError,"changed"):
            p2.inspect_snapshot(**snap)

    def test_partial_api_and_policy_collision(self):
        snap,np=objects()
        snap["pods"]["metadata"]["continue"]="more"
        with self.assertRaisesRegex(ValueError,"incomplete"):
            p2.inspect_snapshot(**snap)
        snap["pods"]["metadata"].pop("continue")
        snap["policies"]["items"]=[np]
        with self.assertRaisesRegex(ValueError,"conflict"):
            p2.inspect_snapshot(**snap)


class ProbeTests(unittest.TestCase):
    def test_local_connections(self):
        host="127.0.0.1"
        ctx=dict(source_ip=host,node="loopback",observer_uid="local",campaign="synthetic",
                 attempt="synthetic-http")
        with p2.make_server(host,0,"uid") as server:
            port=server.server_port
            worker=threading.Thread(target=server.serve_forever,daemon=True)
            worker.start()
            try:
                out=[]
                p2.streams(ctx,[("target",host,"uid"),("witness",host,"uid")],
                           0.30,emit=out.append,port=port)
                self.assertEqual(len(out),4)
                self.assertTrue(all(r["status"]=="OK" and r["http"]==200 for r in out))
                self.assertEqual(len({r["source_port"] for r in out}),4)
                bad=p2.probe(ctx,0,"target",host,"wrong",port=port)
                self.assertEqual(bad["status"],"IDENTITY_ERROR")
            finally:
                server.shutdown()
                worker.join(2)
        with mock.patch.object(socket,"socket",side_effect=OSError("probe unavailable")):
            collected=[]
            with self.assertRaisesRegex(RuntimeError,"instrument"):
                p2.streams(ctx,[("target",host,"uid")],0.1,emit=collected.append,port=port)
            self.assertEqual(collected[0]["status"],"PROBE_ERROR")
        with mock.patch.object(socket.socket,"connect",side_effect=ConnectionRefusedError()):
            self.assertEqual(p2.probe(ctx,1,"target",host,"uid")["status"],"REFUSED")
        with mock.patch.object(socket.socket,"connect",side_effect=TimeoutError()):
            self.assertEqual(p2.probe(ctx,1,"target",host,"uid")["status"],"TIMEOUT")


class AnalyzeTests(unittest.TestCase):
    def test_attribution_and_recovery(self):
        a=observations()
        result=p2.analyze(**a)
        self.assertEqual(result["status"],"POLICY_BLOCK_OBSERVED")
        self.assertEqual(result["attribution"]["first"]["event_id"],"target-8")
        self.assertEqual(result["attribution"]["confirmed"]["event_id"],"target-12")
        self.assertEqual(result["recovery"]["target"]["event_id"],"target-20")
        self.assertEqual(result["instrument"]["target"]["total_timeout_ns"],8*p2.TIMEOUT)
        self.assertEqual(result["instrument"]["target"]["median_period_ns"],p2.INTERVAL)

    def test_unattributed(self):
        for where,val in (("policy_uid","foreign"),("source_port",7),("reason","CONGESTION"),
                          ("utc_ns",[0,10]),("dest_uid","different")):
            a=observations()
            for v in a["verdicts"]:
                v[where]=val
            r=p2.analyze(**a)
            self.assertEqual(r["status"],"REACHABILITY_LOSS")
            self.assertIsNone(r["attribution"])
        a=observations()
        a.update(verdicts=[])
        self.assertEqual(p2.analyze(**a)["status"],"REACHABILITY_LOSS")

    def test_no_false_block(self):
        a=observations()
        t=next(r for r in a["rows"] if r["event_id"]=="target-11")
        t.update(status="HTTP_ERROR",rc=2,error="non_200",http=503)
        self.assertEqual(p2.analyze(**a)["status"],"NO_STABLE_LOSS_BY_HORIZON")
        t.update(status="PROBE_ERROR",rc=1,error="unavailable",http=None)
        self.assertEqual(p2.analyze(**a)["status"],"INCOMPLETE_OBSERVATION")
        a=observations()
        t=next(r for r in a["rows"] if r["event_id"]=="target_health-11")
        t.update(status="HTTP_ERROR",rc=2,error="non_200",http=503)
        self.assertEqual(p2.analyze(**a)["status"],"TARGET_UNAVAILABLE")

    def test_incomplete_windows(self):
        a=observations()
        a["rows"]=[r for r in a["rows"] if r["event_id"]!="target-11"]
        r=p2.analyze(**a)
        self.assertIsNone(r["confirmation"])
        self.assertEqual(r["status"],"INCOMPLETE_OBSERVATION")
        a["rows"]=[r for r in a["rows"] if r["event_id"]!="witness-6"]
        self.assertEqual(p2.analyze(**a)["status"],"INVALID_BASELINE")

    def test_unchanged_control(self):
        a=observations()
        a.update(arm="control",policy=None,removal_ns=None,verdicts=[])
        self.assertEqual(p2.analyze(**a)["status"],"CONTROL_DISRUPTED")
        for r in a["rows"]:
            r.update(status="OK",http=200,error=None,rc=0)
        self.assertEqual(p2.analyze(**a)["status"],"CONTROL_OK")

    def test_integrity(self):
        for change in (dict(dest_uid="foreign"),dict(rc=10),dict(end_mono_ns=1),
                       dict(event_id="witness-0"),dict(attempt="other")):
            a=observations()
            a["rows"][0].update(change)
            with self.assertRaises(ValueError):
                p2.analyze(**a)
        a=observations()
        a.update(removal_ns=[1,1])
        with self.assertRaisesRegex(ValueError,"premature"):
            p2.analyze(**a)


if __name__=="__main__":
    unittest.main()
