"""Offline P2 integration. Simulated API, Hubble and probe rows. Real signed TRG source."""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from src import p2, p2_live as live, p2_replay as offline, p2_evidence as ev, p5_source
from tools import p2_bootstrap as boot, p2_images

NS = p2.NS
T = 1720000000*NS
NAMESPACE = "trg-123456abcdef"
UID = "TEST-policy-UID"
AGENT = "TEST-agent-UID"
ROOT = offline.ROOT


def iso(t):
    return datetime.fromtimestamp(t//NS,timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")+f".{t%NS:09d}Z"


def save(file, *entries):
    file.write_text("".join(json.dumps(row)+"\n" for row in entries))


def rule(meta):
    labels = {"uid":meta["uid"],"namespace":meta["namespace"],"name":meta["name"],
              "derived-from":"NetworkPolicy"}
    return ["k8s:io.cilium.k8s.policy."+k+"="+v for k,v in labels.items()]


def resource(meta):
    params = offline.prepare(meta)
    _,dep,wit,ata = p2.manifests(**params)
    ns = meta["namespace"]
    tnode, cnode = params["target_node"],params["target_node"]+("2" if meta["trial"]["placement"]=="inter" else "")
    snap = {k:dict(kind=v+"List",items=[],metadata=dict(resourceVersion="100")) for k,v in offline.KIND.items()}
    for obj in (dep,wit,ata):
        obj["metadata"].update(uid="uid-"+offline.role(obj),generation=1,resourceVersion="100")
    snap["deployments"]["items"]=[dep,wit]
    snap["ata"]["items"]=[ata]
    ata["status"]=dict(trustState="TRUSTED",observedGeneration=1,
        sourceStates=[dict(type="ControlledEvidence",state="TRUSTED",observed=True,lastCheckedAt=iso(T-NS))])

    def owner(obj):
        return [dict(kind=obj["kind"],controller=True,uid=obj["metadata"]["uid"],name=obj["metadata"]["name"])]

    [client] = p2.manifests(**params,client_node=cnode,endpoints=["192.0.2.1","uid1","192.0.2.2","uid2"])
    for idx, dep_obj in enumerate([dep,wit,client],1):
        role = offline.role(dep_obj)
        if idx<3:
            rs = dict(kind="ReplicaSet",metadata=dict(namespace=ns,name="rs-"+role,uid="rs-"+role,
                labels=dep_obj["metadata"]["labels"],ownerReferences=owner(dep_obj)),spec={})
            snap["replicasets"]["items"].append(rs)
            pod = copy.deepcopy(dep_obj["spec"]["template"])
            pod["metadata"].update(name=role+"-pod",ownerReferences=owner(rs))
        else:
            pod = client
        pod["metadata"].update(uid=f"uid{idx}",namespace=ns)
        pod["spec"]["nodeName"] = cnode if idx==3 else tnode
        cs = dict(name=role,ready=True,state={"running":{}},imageID=pod["spec"]["containers"][0]["image"],
                  restartCount=0,containerID="container-"+role)
        pod.update(kind="Pod",status=dict(containerStatuses=[cs],podIP=f"192.0.2.{idx}",phase="Running"))
        snap["pods"]["items"].append(pod)
    policy = dict(kind="NetworkPolicy",
        metadata=dict(name="trustgap-quarantine-"+dep["metadata"]["name"],namespace=ns,uid=UID,
                      creationTimestamp=iso(T+NS),resourceVersion="104"),
        spec=dict(podSelector=dict(matchLabels={p2.QUARANTINE:"true"}),policyTypes=["Ingress","Egress"]))
    return snap,policy


def source(directory,meta,positive):
    sub = directory/"source"
    sub.mkdir()
    store = p5_source.source.EvidenceStore(key_path=p5_source.VolatileKey(),
        log_path=sub/"evidence_log.jsonl",pubkey_path=sub/"public.raw")
    meta["key"]=store.public_key_b64
    ref = offline.prepare(meta)["target_ref"]
    def record(index,t,doc,route="get"):
        return dict(event_id="GET"+str(index),campaign=meta["campaign"],attempt=meta["attempt"],status="OK",
                    method="GET" if route=="get" else "POST",http_code=200,error=None,returncode=0,
                    route=route,subject=ref,request_id="read-"+str(index),record=doc,start=dict(utc_ns=t,mono_ns=t),end=dict(utc_ns=t+100000,mono_ns=t+100000))
    with mock.patch.object(p5_source.source,"now_iso",side_effect=[iso(t) for t in (T-3*NS,T-3*NS,T+10,T+20)]):
        doc = store.get_latest(ref)
        log = [record(1,T-NS,doc)]
        if positive:
            doc = store.revoke(ref)
            log.append(record(2,T,doc,"revoke"))
        log.append(record(3,T+NS//2,doc))
    save(sub/"access.jsonl",*log)


def endpoint_sample(policy, ids, t):
    target = ids["target"]
    tags = rule(policy["metadata"])
    repo = dict(revision=7,policy=json.dumps([dict(Labels=tags,DefaultDeny=True,Ingress=d)
                                              for d in (True,False)]))
    cep = dict(metadata=dict(namespace=NAMESPACE,name=target["name"],uid="CEP",
        ownerReferences=[dict(kind="Pod",name=target["name"],uid=target["uid"])]),
        status=dict(id=14,identity=dict(id=1337)))
    status = {"external-identifiers":{"k8s-pod-name":target["name"],"k8s-namespace":NAMESPACE},
              "state":"ready","networking":{"addressing":[{"ipv4":target["ip"]}]},
              "identity":{"id":1337},"policy":{"realized":{"policy-enabled":"both","policy-revision":7}}}
    return dict(agent=AGENT,start_ns=t,end_ns=t+1000,repository=repo,cep=cep,
                endpoint=[dict(id=14,status=status)],flows=[])


def flow(ids, t, port, policy=None, direct=True):
    def end(k):
        return dict(namespace=NAMESPACE,pod_name=ids[k]["name"],identity=1337)
    pkt = dict(uuid=f"TEST-{port}",time=iso(t),node_name=ids["target"]["node"],
        l4=dict(TCP=dict(source_port=port,destination_port=8080,flags=dict(SYN=True))),
        IP=dict(source=ids["client"]["ip"],destination=ids["target"]["ip"]),
        source=end("client"),destination=end("target"),traffic_direction="INGRESS",
        verdict="DROPPED" if policy else "FORWARDED")
    if policy:
        pkt.update(drop_reason_desc="POLICY_DENIED",drop_reason=133)
        if direct:
            pkt.update(ingress_denied_by=[dict(labels=rule(policy["metadata"]))])
    return dict(flow=pkt,time=iso(t))


def fixture(root, number=1, direct=True):
    positive = number==1
    trial = dict(p2.plan()[number-1],id=f"p2-{number:02}",exp="p2",workers=1)
    attempt = "pilot-"+trial["id"]+"-"+NAMESPACE[4:]
    directory = root/"pilots"/attempt
    directory.mkdir()
    cilium = dict(local=dict(node=offline.NAME+"-worker",uid=AGENT,image=ev.AGENT),operator=dict(image=ev.OPERATOR))
    meta = dict(trial=trial,attempt=attempt,namespace=NAMESPACE,campaign=offline.CAMPAIGN,
        pilot=True,operator="TEST-operator",target_name="target-pod",cilium=cilium,clock_id="synthetic",
        epoch=dict(mono_ns=0,utc_ns=T-5*NS))
    source(directory,meta,positive)
    before,policy = resource(meta)
    initial = offline.inspect(meta,before)
    ids = initial["identities"]
    after = copy.deepcopy(before)
    events = {k:[] for k in offline.WATCH}
    if positive:
        after["policies"]["items"]=[policy]
        target = after["pods"]["items"][0]
        target["metadata"]["labels"][p2.QUARANTINE]="true"
        target["metadata"]["resourceVersion"]="103"
        ata = after["ata"]["items"][0]
        ata["status"].update(trustState="REVOKED",currentEnforcementAction="quarantine")
        ata["status"]["sourceStates"][0]["state"]="REVOKED"
        ata["metadata"]["resourceVersion"]="105"
        events["ata"].append(dict(type="MODIFIED",object=ata))
        events["pods"].append(dict(type="MODIFIED",object=target))
        gone = copy.deepcopy(policy)
        gone["metadata"]["resourceVersion"]="120"
        events["policies"]=[dict(type="ADDED",object=policy),dict(type="DELETED",object=gone)]
        patch = dict(method="PATCH",path=live.api_paths(NAMESPACE)["pods"]+"/target-pod",
            code=200,failed=False,start_ns=T+NS,headers_ns=T+NS+100,sequence=1)
        post = dict(method="POST",path=live.api_paths(NAMESPACE)["policies"],
            code=201,failed=False,start_ns=T+NS+200,headers_ns=T+NS+300,sequence=2)
        for call in (patch,post):
            call.update(reconcile_id="rec",start_clock_mono_ns=call["start_ns"],
                        headers_clock_mono_ns=call["headers_ns"])
    ata = after["ata"]["items"][0]
    name = ata["metadata"]["name"]
    base = dict(reconcile_id="rec",uid=ata["metadata"]["uid"],name=name,failed=False,
                state="REVOKED" if positive else "TRUSTED",action="quarantine" if positive else "")
    log = [dict(base,phase=stage,mono_ns=t,utc_ns=t,resource_version=rv) for stage,t,rv in
           (("decision",T+NS-100,"100"),("request",T+NS+500,"100"),("response",T+NS+900,"105"))]
    save(root/"logs"/(attempt+"-status.jsonl"),*log)
    put = dict(reconcile_id="rec",sequence=3,method="PUT",code=200,failed=False,
        start_clock_mono_ns=T+NS+600,headers_clock_mono_ns=T+NS+800,
        path=live.api_paths(NAMESPACE)["ata"]+"/"+name+"/status")
    save(root/"logs"/(attempt+"-transport.jsonl"),*([patch,post,put] if positive else [put]))
    save(root/"logs"/(attempt+"-collector.jsonl"),dict(reconcile_id="rec",request_id="read-3",
        start_mono_ns=T+NS//2-100,end_mono_ns=T+NS//2+200000,failed=False,
        artifact_ref=ata["spec"]["artifactRef"],strategy="PeriodicUniform",source_type="ControlledEvidence"))
    final = copy.deepcopy(after)
    final["policies"]["items"]=[]
    empty = copy.deepcopy(before)
    for k in empty:
        empty[k]["items"]=[]
    data = dict(meta=meta,empty=empty,before=before,after=after,final=final,after_ns=T+60*NS+500000,
        deletion=dict(uid=UID,start_ns=T+61*NS,end_ns=T+61*NS+1000,request=dict(preconditions=dict(uid=UID,resourceVersion="104"))) if positive else None,
        t0=[T,T+(100000 if positive else 0)],stop_ns=T+77*NS,agent_final=cilium,operator_end=meta["operator"])
    save(directory/"p2.json",data)
    for k in offline.WATCH:
        save(directory/("watch-"+k+".jsonl"),dict(rv="100",rc=0,start_ns=T-NS,end_ns=T+78*NS,events=events[k]))
    logs = {k:[] for k in offline.ROLES}
    flows = []
    for seq in range(312):
        start = T-2*NS+seq*p2.INTERVAL+5000000
        for key in offline.FLOWS:
            role = key.split("_")[0]
            observer = role if key.endswith("health") else "client"
            src,dst=ids[observer],ids[role]
            loss = key=="target" and positive and T+NS<start<T+61*NS
            end = start+(p2.TIMEOUT if loss else 1000000)
            port = 15000+seq
            logs[observer].append(dict(schema="p2/1",event_id=f"{key}-{seq}",seq=seq,flow=key,
                attempt=attempt,campaign=meta["campaign"],observer_uid=src["uid"],node=src["node"],
                source_ip=src["ip"] if observer=="client" else "127.0.0.1",source_port=port,
                dest_uid=dst["uid"],dest_ip=dst["ip"] if observer=="client" else "127.0.0.1",dest_port=8080,
                response_uid=dst["uid"] if not loss else None,status="TIMEOUT" if loss else "OK",
                http=None if loss else 200,error="connect_timeout" if loss else None,rc=5 if loss else 0,
                start_utc_ns=start,end_utc_ns=end,start_mono_ns=start-T+5*NS,end_mono_ns=end-T+5*NS,
                monotonic_resolution_ns=1,utc_resolution_ns=1,timeout_ns=p2.TIMEOUT,clock_id=meta["clock_id"]))
            if key=="target" and 30<=seq<36:
                flows.append(flow(ids,start+20000,port,policy if positive else None,direct))
    for k,rows in logs.items():
        save(directory/(k+".jsonl"),*rows)
    samples = [endpoint_sample(policy,ids,T+t*NS) for t in (2,12)] if positive else [dict(agent=AGENT)]
    samples[-1]["flows"]=flows
    save(directory/"cilium.jsonl",*samples)
    return directory,trial


class Integration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT/"tests",prefix="test_p2-")
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        for sub in ("manifests","pilots","logs"):
            (root/sub).mkdir()
        plan = "manifests/p2-plan.jsonl"
        (root/plan).write_bytes((ROOT/plan).read_bytes())
        self.enterContext(mock.patch.object(offline,"ROOT",root))

    def test_pilots_and_replay(self):
        stages=[]
        for i in (1,4):
            path,trial = fixture(self.root,i)
            row = offline.replay(path)
            self.assertEqual(row["status"],"ok",row)
            self.assertEqual(row["report"]["instrument"]["witness"]["n"],240)
            if i==1:
                self.assertEqual(row["causal"],"confirmed")
                self.assertTrue(all(row["report"]["recovery"].values()))
                self.assertEqual(row["report"]["attribution"]["methods"],["direct"]*5)
            else:
                self.assertEqual(row["p2"],"CONTROL_OK")
                self.assertEqual(row["visibility"]["forwarded_probes"],6)
            save(self.root/"logs"/(path.name+"-result.jsonl"),row)
            stages += [dict(tag="start",plan=trial,stage="pilot",attempt=path.name,campaign=offline.CAMPAIGN),
                       dict(tag="end",attempt=path.name,status="ok")]
        save(self.root/"logs/attempts.jsonl",*stages)
        count = offline.progress(self.root)
        self.assertTrue(count["available"])
        self.assertEqual(count["main"]["completed"],0)
        self.assertEqual(count["pilot"]["completed"],2)
        save(self.root/"logs/attempts.jsonl",*stages[2:],*stages[:2])
        self.assertFalse(offline.progress(self.root)["available"])

    def test_independent_and_conflict(self):
        path,_ = fixture(self.root,direct=False)
        row=offline.replay(path)
        self.assertEqual(row["report"]["attribution"]["methods"],["independent"]*5)
        samples = offline.records(path/"cilium.jsonl")
        samples[0]["endpoint"][0]["status"]["policy"]["realized"]["policy-enabled"]="audit-both"
        save(path/"cilium.jsonl",*samples)
        self.check_unattributed(path)

    def check_unattributed(self,path):
        row=offline.replay(path)
        self.assertEqual(row["causal"],"indeterminate")
        self.assertEqual(row["p2"],"REACHABILITY_LOSS")
        self.assertIsNotNone(row["report"]["confirmation"])
        self.assertIsNone(row["report"]["attribution"])

    def test_wrong_rule_wrong_direction_duplicate(self):
        path,_=fixture(self.root)
        samples=offline.records(path/"cilium.jsonl")
        flows=samples[1]["flows"]
        flows[2]["flow"]["traffic_direction"]="EGRESS"
        flows[3]["flow"]["ingress_denied_by"][0]["labels"][0]+="other"
        flows.append(copy.deepcopy(flows[0]))
        save(path/"cilium.jsonl",*samples)
        self.check_unattributed(path)
        self.assertEqual(offline.replay(path)["visibility"]["duplicate"],1)

    def test_watch_error_and_ip_reuse(self):
        path,_=fixture(self.root)
        target=path/"watch-pods.jsonl"
        [part]=offline.records(target)
        save(target,dict(part,rc=1))
        self.check_unattributed(path)
        part["events"][0]["object"]["metadata"]["uid"]="different"
        save(target,part)
        self.check_unattributed(path)

    def test_unrelated_or_existing_policy(self):
        path,_=fixture(self.root)
        [data]=offline.records(path/"p2.json")
        data["empty"]["policies"]=data["after"]["policies"]
        save(path/"p2.json",data)
        self.check_unattributed(path)

    def test_trust_and_response_identity(self):
        path,_=fixture(self.root)
        journal=path/"source/access.jsonl"
        reads=offline.records(journal)
        reads[-1]["record"]["statement"]["version"]=3
        save(journal,*reads)
        self.check_unattributed(path)
        probes=offline.records(path/"client.jsonl")
        probes[0]["response_uid"]="different"
        save(path/"client.jsonl",*probes)
        with self.assertRaises(ValueError):
            offline.replay(path)

    def test_oci_and_lane_guards(self):
        docs=json.loads(p2_images.LOCK.read_bytes())
        for role in ("target","other"):
            check=p2_images.verified(docs,role)
            self.assertNotEqual(check["config_digest"],check["manifest_digest"])
        docs["target"]["config"]=docs["other"]["config"]
        with self.assertRaises(ValueError):
            p2_images.verified(docs,"target")
        with mock.patch.dict("os.environ",{"TRG_LANE":"suite"}), mock.patch.object(boot.lab,"cmd") as cmd:
            with self.assertRaises(ValueError):
                boot.check_target()
            cmd.assert_not_called()
        text=f'kind: DaemonSet\n  image: "{ev.AGENT}"\n  image: {ev.OPERATOR}\n  enable-hubble: "true"\n'
        boot.verify_render(text.encode())
        with self.assertRaises(ValueError):
            boot.verify_render((text+"image: unexpected\n").encode())

    def test_selective_withdrawal(self):
        path,_=fixture(self.root)
        [data]=offline.records(path/"p2.json")
        meta=data["meta"]
        np=data["after"]["policies"]["items"][0]
        meta["namespace_uid"]="test-ns"
        owner=dict(metadata=dict(uid="test-ns",labels={live.lab.L:live.lab.C}))
        self.enterContext(mock.patch.object(live,"ROOT",self.root))
        k=self.enterContext(mock.patch.object(live.lab,"k",return_value=b'{"kind":"Status","status":"Success"}'))
        other=copy.deepcopy(np)
        other["metadata"]["uid"]="collision"
        read=self.enterContext(mock.patch.object(live,"get",side_effect=[owner,other]))
        with self.assertRaises(ValueError):
            live.withdraw(meta,np,data["t0"],data["after_ns"])
        k.assert_not_called()
        read.side_effect=[owner,np,data["final"]["policies"]]
        live.withdraw(meta,np,data["t0"],data["after_ns"])
        k.assert_called_once()
        self.assertEqual(k.call_args.kwargs["body"]["preconditions"],dict(uid=UID,resourceVersion="104"))
        self.assertEqual(k.call_args.args[2],live.api_paths(NAMESPACE)["policies"]+"/"+np["metadata"]["name"])

    def test_wrong_reconcile_invalidates_attribution(self):
        path,_=fixture(self.root)
        target=self.root/"logs"/(path.name+"-collector.jsonl")
        [collector]=offline.records(target)
        save(target,dict(collector,reconcile_id="unrelated"))
        self.check_unattributed(path)

    def test_conflicting_uuid_drops_both(self):
        path,_=fixture(self.root)
        samples=offline.records(path/"cilium.jsonl")
        flow=copy.deepcopy(samples[-1]["flows"][0])
        flow["flow"]["verdict"]="FORWARDED"
        samples[-1]["flows"].append(flow)
        save(path/"cilium.jsonl",*samples)
        self.check_unattributed(path)

    def test_occasional_timeout_not_causal_without_drops(self):
        path,_=fixture(self.root)
        samples=offline.records(path/"cilium.jsonl")
        for flow in samples[-1]["flows"]:
            flow["flow"]["drop_reason_desc"]="NO_ROUTE"
        save(path/"cilium.jsonl",*samples)
        self.check_unattributed(path)
