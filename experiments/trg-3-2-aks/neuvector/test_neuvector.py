"""Tests unitaires sur doublures strictement en mémoire. Aucun résultat expérimental."""
import base64
import collections
from copy import deepcopy
import datetime
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

sys.path.insert(0,str(Path(__file__).resolve().parent))
import adapter as A
import readiness as R
import review as M
import sampling
from plan import TARGET_NS as N, PEER_NS as P, S, EPS, PINS, source, decode, pack, sha, plan, positions

ID="nv32-01-2"
NODE="worker-a"
PIC="registry.invalid/unit@sha256:"+"f"*64
START=1_800_000_000*S


def enc(x):
    return base64.b64encode(x).decode("ascii")


def iso(t):
    dt=datetime.datetime.fromtimestamp(t//S,tz=datetime.timezone.utc)
    ns=(".%09d"%(t%S)).rstrip("0").rstrip(".")
    return dt.strftime("%Y-%m-%dT%H:%M:%S")+ns+"Z"


def lines(rows):
    return b"".join(pack(x)+b"\n" for x in rows)


def fixture():
    decision=Ed25519PrivateKey.generate()
    origin=Ed25519PrivateKey.generate()
    cfg=dict(ClusterUID="cluster-uid",NamespaceUID="ns-uid",Namespace=N,Workload="sample",Image=PIC,
             Backend="C",JournalNamespace="separate",JournalName="fence",JournalUID="journal-uid",
             PublicKeyB64=enc(decision.public_key().public_bytes_raw()),
             SourceKeyB64=enc(origin.public_key().public_bytes_raw()))
    binding=dict(Backend="C",AssessmentUID="ata-uid",WorkloadUID="deploy-uid",Image=PIC,SpecHash="a"*64)
    def sign(t,g,intent="revoke"):
        state="REVOKED" if intent=="revoke" else "TRUSTED"
        scope=A.scope_hash(cfg)
        body=pack(dict(subject=PIC,status=state.lower(),issued_at=iso(t),version=g,
                       reason=":".join(("TRG32/v1",scope,"ata-uid","deploy-uid",intent))))
        record=dict(Binding=binding,Generation=g,Version=g,Issued=iso(t),Decided=iso(t),
                    Expires=iso(t+12*S),Digest=sha(body),KeyPin=sha(A.wire(cfg["SourceKeyB64"])),
                    State=state,Action="quarantine" if state=="REVOKED" else "")
        message=A.wire(record)
        signed=decision.sign(b"TRG32/decision/v1\n"+scope.encode()+b"\n"+message)
        return dict(journal_uid=cfg["JournalUID"],journal_rv=str(g+50),anchor_rv=str(g+80),
                    anchor=message.decode(),record=message.decode(),signature=enc(signed),
                    payload_b64=enc(body),source_signature=enc(origin.sign(body)))
    return cfg,sign


def metadata(name,uid,ns=N):
    return dict(name=name,namespace=ns,uid=uid,resourceVersion="100")


def owner(kind,name,uid):
    return dict(apiVersion="apps/v1",kind=kind,name=name,uid=uid,controller=True)


def pod_and_refs(uid):
    labels={"trg31.io/target":"sample","trg32.io/trial":ID,"trg32.io/role":"target"}
    container=("a" if uid=="pod-a" else "c")*64
    spec=dict(containers=[dict(image=PIC,name="app")],nodeName=NODE,automountServiceAccountToken=False)
    m=dict(metadata(uid,uid),labels=labels,ownerReferences=[owner("ReplicaSet","set","rs-uid")])
    live=dict(name="app",imageID=PIC,containerID="containerd://"+container,ready=True,restartCount=0,
              state={"running":{}})
    pod=dict(apiVersion="v1",kind="Pod",metadata=m,spec=spec,status=dict(phase="Running",containerStatuses=[live]))
    dspec=dict(replicas=1,selector=dict(matchLabels={"trg31.io/target":"sample"}),
               template=dict(metadata=dict(labels=labels),spec=spec))
    dep=dict(apiVersion="apps/v1",kind="Deployment",metadata=metadata("sample","deploy-uid"),spec=dspec)
    rs=dict(apiVersion="apps/v1",kind="ReplicaSet",spec=dspec,
            metadata=dict(metadata("set","rs-uid"),ownerReferences=[owner("Deployment","sample","deploy-uid")]))
    ata=dict(apiVersion="trust.trustgap.io/v1alpha1",kind="ArtifactTrustAssessment",
             metadata=metadata("assess","ata-uid"),spec=dict(artifactRef=PIC,enforcementPolicy=dict(onRevoked="quarantine"),
                workload=dict(kind="Deployment",name="sample",namespace=N)))
    return pod,dict(deployment=dep,replicaset=rs,assessment=ata)


class NoNetwork:
    """Only constructed in unit tests."""
    def __init__(self):
        self.blocked=set()
        self.calls=[]
        self.domain=N
        self.drop=False

    def call(self,cid,op):
        self.calls.append((cid,op))
        if self.drop and op=="withdraw":
            raise TimeoutError
        if op in ("withdraw","restore"):
            if op=="withdraw":self.blocked.add(cid)
            else:self.blocked.remove(cid)
            return {}
        if op=="config":
            return {"config":dict(quarantine=cid in self.blocked,
                                  quarantine_reason="user-configured" if cid in self.blocked else "")}
        result=dict(id=cid,pod_name="pod-a" if cid[0] in "ab" else "pod-b",domain=self.domain,host_name=NODE,host_id="h1",enforcer_id="e1",state="protect")
        if cid[0] in "ac":
            result["share_ns_with"]=("b" if cid[0]=="a" else "d")*64
        else:
            result.update(cap_quarantine=True,display_name="pod-a" if cid[0]=="b" else "pod-b")
            if cid in self.blocked:result["state"]="quarantined"
        return dict(workload=result)


class Adapter(unittest.TestCase):
    def setUp(self):
        self.cfg,self.sign=fixture()
        self.now=START
        fixed=patch.object(A.time,"time_ns",return_value=self.now+S)
        fixed.start()
        self.addCleanup(fixed.stop)
        self.logs=[]
        # Never grade the CI host clock with unit fixtures.
        moments=iter(range(self.now,self.now+S,100))
        timer=patch.object(A,"stamp",side_effect=lambda:stamps(next(moments)))
        timer.start()
        self.addCleanup(timer.stop)
        self.api=NoNetwork()
        self.proofs=[self.sign(self.now-2*S,2),self.sign(self.now,3,"grant")]
        self.bridge=A.Bridge(ID,self.cfg,NODE,self.api,self.observe,self.logs.append)

    def observe(self,action,uid):
        pod,objects=pod_and_refs(uid)
        return pod,self.proofs[action=="restore"],objects

    def test_domain_and_scope(self):
        self.api.domain="another-domain"
        with self.assertRaisesRegex(ValueError,"child"):self.bridge.apply("withdraw","pod-a")
        self.assertEqual(len(self.api.calls),1)
        with self.assertRaisesRegex(ValueError,"trial"):
            A.Bridge("nv32-01-1",self.cfg,NODE,self.api,self.observe,self.logs.append)
        with self.assertRaisesRegex(ValueError,"service"):A.Transport("external.invalid",None,None)

    def test_signature_tamper(self):
        p=self.proofs[0]
        with self.assertRaises(InvalidSignature):
            A.verify_record(dict(self.cfg,ClusterUID="foreign"),p,"withdraw",self.now)
        with self.assertRaisesRegex(ValueError,"fence"):
            A.verify_record(self.cfg,dict(p,anchor=""),"withdraw",self.now)
        with self.assertRaises(InvalidSignature):
            A.verify_record(self.cfg,dict(p,source_signature=p["signature"]),"withdraw",self.now)

    def test_renewal_never_restores(self):
        with self.assertRaisesRegex(ValueError,"source"):
            A.verify_record(self.cfg,self.sign(self.now,3,"renew"),"restore",self.now)
        with self.assertRaisesRegex(ValueError,"state"):
            A.verify_record(self.cfg,self.proofs[0],"restore",self.now)
        with self.assertRaisesRegex(ValueError,"expired_restore"):
            A.verify_record(self.cfg,self.proofs[1],"restore",self.now+12*S-EPS)
        self.assertEqual(A.verify_record(self.cfg,self.proofs[0],"withdraw",self.now+100*S)["State"],"REVOKED")

    def test_reject_foreign_owner(self):
        pod,p,objects=self.observe("withdraw","pod-a")
        pod["metadata"]["ownerReferences"][0]["uid"]="other"
        self.bridge.observe=lambda *_:(pod,p,objects)
        with self.assertRaisesRegex(ValueError,"controller_ref"):
            self.bridge.apply("withdraw","pod-a")
        self.assertFalse(self.api.calls)

    def test_no_retry(self):
        self.api.drop=True
        with self.assertRaisesRegex(ValueError,"interrupted"):self.bridge.apply("withdraw","pod-a")
        with self.assertRaisesRegex(ValueError,"order"):self.bridge.apply("withdraw","pod-a")
        self.assertEqual(sum(op=="withdraw" for _,op in self.api.calls),1)
        self.assertEqual(self.logs[-1]["kind"],"interrupted")

    def test_no_release_on_incomplete_session(self):
        with self.assertRaisesRegex(ValueError,"order"):self.bridge.apply("restore","pod-a")
        self.bridge.apply("withdraw","pod-a")
        with self.assertRaises(ValueError):self.bridge.apply("replacement","pod-a")
        self.assertFalse(any(op=="restore" for _,op in self.api.calls))

    def test_active_api_reader_and_cas(self):
        pod,proof,refs=self.observe("withdraw","pod-a")
        target=dict(kind="ConfigMap",apiVersion="v1",metadata=metadata("trg31-anchor","anchor"),
                    data=dict(record=proof["record"]))
        target["metadata"]["labels"]={"trg31.io/target":"sample","trg31.io/manager":"controller31",
                "trg31.io/assessment":"ata-uid","trg31.io/workload":"deploy-uid"}
        fence=dict(kind="ConfigMap",apiVersion="v1",metadata=metadata("fence","journal-uid","separate"),
                   data={k:proof[k] for k in ("record","signature")})
        table={"pod-a":pod,"sample":refs["deployment"],"assess":refs["assessment"],"set":refs["replicaset"],
               "trg31-anchor":target,"fence":fence}
        task=dict(assessment="assess",pod="pod-a",uid="pod-a",cluster_uid="cluster-uid",namespace_uid="ns-uid",
                  replicaset="set",exclusive_until_ns=self.now+30*S,payload_b64=proof["payload_b64"],
                  source_signature=proof["source_signature"])
        reader=A.LiveReader(self.cfg,lambda path:table[path.split("/")[-1]],lambda *_:task)
        self.assertEqual(reader("withdraw","pod-a")[0],pod)
        previous=reader.get
        def conflict(path):
            original=deepcopy(previous(path))
            if path.endswith("/fence"):fence["metadata"]["resourceVersion"]="101"
            return original
        reader.get=conflict
        with self.assertRaisesRegex(ValueError,"concurrent"):reader("withdraw","pod-a")

    def test_replay_bridge_attribution(self):
        members=[]
        for action,uid in zip(A.ACTIONS,("pod-a","pod-b","pod-b")):
            self.bridge.apply(action,uid)
            members.append(dict(uid=uid,container=("a" if uid=="pod-a" else "c")*64,name=uid,node=NODE))
        signals=[dict(generation=g,utc_ns=self.now-2*S) for g in (2,2,3)]
        M.verify_bridge(lines(self.logs),members,signals)
        self.logs[1]["projection"]["parent"]="0"*64
        with self.assertRaisesRegex(ValueError,"api_projection"):M.verify_bridge(lines(self.logs),members,signals)
        self.assertFalse(any("signature" in r or "payload_b64" in r for r in self.logs))

def stamps(t):
    return dict(lo=t,utc=t,hi=t)


def sequence():
    cfg,sign=fixture()
    events=[]
    logs=[]
    selected=(3,4)
    for i,offset in enumerate((-2,4,10,160,165,170,175),1):
        t=START+offset*S
        action="revoke" if i==3 else ("grant" if i in (1,4) else "renew")
        proof=sign(t,i,action)
        state="REVOKED" if i==3 else "TRUSTED"
        signal=dict(event="trg31_decision",generation=i,mono_before_ns=t,mono_after_ns=t,utc_ns=t,
                    backend="C",state=state,image=PIC,assessmentUID="ata-uid",assessmentRV=str(123+i),
                    workloadUID="deploy-uid")
        out=dict(event="trg32_journal_commit",pre=[t+10]*3,post=[t+20]*3,generation=i,
                 uid=cfg["JournalUID"],rv=str(i+50),previous_rv=str(i+49),scope_sha256=A.scope_hash(cfg),
                 data=dict(record=proof["record"],signature=proof["signature"]),record_sha256=sha(proof["record"].encode()))
        logs.extend([signal,out])
        if i in selected:
            events.append(dict(signal,proof=proof,action="withdraw" if i==3 else "restore",request_ns=t))
            if i==3:events.append(dict(events[0],action="replacement"))
    doc=dict(config=cfg,main=dict(plan=dict(start_ns=START)),replacement=dict(plan=dict(start_ns=START+100*S)),
             events=events)
    control=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=PIC,
                 decision_key=cfg["PublicKeyB64"],source_key=cfg["SourceKeyB64"],backend="C")
    return doc,control,logs


def denied_frames(replacement=False):
    for a,b in M.V.PAIRS[:2]:
        for mode in M.V.MODES:
            for i in range(320):
                t=START+i*S//4
                persistent=(mode=="persistent")
                if not replacement and i<=40 or replacement and i>240 and not persistent:
                    yield dict(src=a,dst=b,mode=mode,seq=i,attempt_ns=t,result_ns=t+90,outcome="ok",
                               connect_ns=t if not persistent or i==0 else None,stage="response",
                               connected_ns=t+15 if not persistent or i==0 else None,
                               sent_ns=t+30,received_ns=t+45,responded_ns=t+60,reply_ns=t+70)
                else:
                    closed=replacement and persistent and i>0
                    yield dict(src=a,dst=b,mode=mode,seq=i,attempt_ns=t,result_ns=t+180_000_000,
                               outcome="closed" if closed else "timeout",connected_ns=None,
                               connect_ns=None if closed or persistent and not replacement else t,
                               stage="closed" if closed else "response" if persistent and not replacement else "connect",
                               sent_ns=t+30 if persistent and not replacement else None,
                               received_ns=None,responded_ns=None,reply_ns=None)


def daemon_fixture():
    images={"controller":"sha256:"+"a"*64,"enforcer":"sha256:"+"b"*64}
    ds=dict(apiVersion="apps/v1",kind="DaemonSet",metadata=dict(metadata(R.ENFORCER,"ds",R.NS),generation=1),
            status=dict(observedGeneration=1,numberReady=2,updatedNumberScheduled=2,desiredNumberScheduled=2,
                        numberMisscheduled=0))
    def process(app,node,i):
        m=dict(metadata("pod-"+str(i),"pod-"+str(i),R.NS),labels={"app":app},
               ownerReferences=[owner("DaemonSet",R.ENFORCER,"ds")])
        digest=images["controller" if app==R.CONTROL else "enforcer"]
        x=dict(name=app,imageID=digest,ready=True,state={"running":{}},containerID="containerd://"+str(i)*64)
        return dict(kind="Pod",apiVersion="v1",metadata=m,spec=dict(nodeName=node),
                    status=dict(phase="Running",containerStatuses=[x],podIP="10.20.30."+str(i)))
    nodes=[NODE,"worker-b"]
    enforcers=[process(R.ENFORCER,n,i+1) for i,n in enumerate(nodes)]
    service=dict(kind="Service",apiVersion="v1",metadata=metadata(R.SERVICE,"api",R.NS),
                 spec=dict(type="ClusterIP",clusterIP="10.5.6.1",ports=[dict(port=10443,protocol="TCP")],
                           selector={"app":R.CONTROL}))
    m=dict(metadata("slice","slice",R.NS),labels={"kubernetes.io/service-name":R.SERVICE},
           ownerReferences=[dict(uid="api",kind="Service")])
    endpoint=dict(targetRef=dict(uid="pod-3",kind="Pod",namespace=R.NS),conditions=dict(ready=True),
                  addresses=["10.20.30.3"])
    es=dict(kind="EndpointSlice",apiVersion="discovery.k8s.io/v1",metadata=m,addressType="IPv4",
            ports=[dict(port=10443,protocol="TCP")],endpoints=[endpoint])
    return dict(daemonset=ds,controllers=[process(R.CONTROL,NODE,3)],enforcers=enforcers,service=service,
                slices=[es],cluster_uid="lab",utc_ns=START),nodes,"lab",images,START


class Checks(unittest.TestCase):
    def test_pins_and_proposed_order(self):
        for file in PINS:self.assertTrue(source(file))
        self.assertEqual(Path(__file__).with_name("plan.json").read_bytes(),pack(plan())+b"\n")
        rows=positions()
        self.assertEqual(len({x["id"] for x in rows}),16)
        seen=collections.Counter()
        for a,b in zip(rows[::2],rows[1::2]):
            self.assertEqual({a["arm"],b["arm"]},{"TRG32","NeuVector"})
            self.assertTrue(all(a[k]==b[k] for k in ("pair","target_node","client_node","witness_node","placement")))
            seen[a["placement"],a["target_node"],a["arm"]]+=1
        self.assertEqual(sorted(seen.values()),[1]*8)

    def test_missing_and_copies(self):
        with self.assertRaisesRegex(ValueError,"duplicate_key"):decode(b'{"x":1,"x":2}')
        with self.assertRaisesRegex(ValueError,"copies"):
            M.replay(Path(__file__).parent,Path(__file__).parent,"a"*64)
        with self.assertRaisesRegex(ValueError,"incomplete_pair"):
            M.pair_summary(positions()[0],positions()[2])
        with self.assertRaisesRegex(ValueError,"truncation"):list(M.V.rows(b"{}"))
        incomplete=pack(dict(scope="approved-lab-only",plan_sha256=sha(pack(plan())),campaign="test",
                        nodes=["w1","w2"],engines={"TRG32":"1"*64,"NeuVector":"2"*64},arms=[]))
        with patch.object(M,"read_pair",return_value=incomplete):
            with self.assertRaisesRegex(ValueError,"incomplete_series"):
                M.replay(Path(__file__).parent,Path(__file__).parents[1],sha(incomplete))

    def test_no_outcome_on_missing_cost(self):
        costs=[dict(seq=i,utc_ns=START+i*S,processes=[
                dict(kind="engine",process_sha256="e"*64,cpu_ns=i,rss_bytes=1+i),
                dict(kind="adapter",process_sha256="f"*64,cpu_ns=2*i,rss_bytes=100-i)]) for i in range(81)]
        a=M.costs(costs,START,"NeuVector")
        self.assertEqual(a["total_cpu_ns"],a["engine_cpu_ns"]+a["adapter_cpu_ns"])
        self.assertLess(a["peak_sum_rss_bytes"],a["engine_peak_rss_bytes"]+a["adapter_peak_rss_bytes"])
        with self.assertRaisesRegex(ValueError,"cost_samples"):M.costs(costs[:-1],START,"NeuVector")
        costs[7]["processes"][1]["cpu_ns"]=0
        with self.assertRaisesRegex(ValueError,"cost_reset"):M.costs(costs,START,"NeuVector")

    def test_timer_and_offsets(self):
        sample=[stamps(START+(i-480)*(S//4)) for i in range(801)]
        clock=M.clock_proof({"samples":sample},START)
        exchanges=[]
        for i in range(24):
            t=START+(-10 if i<12 else 80)*S+i*10_000_000
            exchanges.append([stamps(t),stamps(t+EPS),stamps(t+EPS)])
        M.check_sync(exchanges,START,[clock,M.V.Clock()])
        exchanges[0][1]=stamps(exchanges[0][1]["utc"]+1)
        with self.assertRaisesRegex(ValueError,"offset"):M.check_sync(exchanges,START,[clock,M.V.Clock()])
        with self.assertRaisesRegex(ValueError,"clock_coverage"):M.clock_proof({"samples":sample[:-1]},START)
        sample[5]=stamps(sample[6]["utc"])
        with self.assertRaisesRegex(ValueError,"clock_gap"):M.clock_proof({"samples":sample},START)

    def test_signed_cas(self):
        proof,root,trace=sequence()
        proof_events=M.signals(proof,root)
        M.controller_trace(lines(trace),proof,proof_events)
        with self.assertRaisesRegex(ValueError,"truncated_lease"):M.controller_trace(lines(trace[:-4]),proof,proof_events)
        trace[3]["previous_rv"]="50"
        with self.assertRaisesRegex(ValueError,"trace_cas"):M.controller_trace(lines(trace),proof,proof_events)

    def test_positive_late_and_closed(self):
        data=list(denied_frames())
        t0=START+10*S
        self.assertEqual(M.main_service(data,t0)["service"],"observed")
        data[320+60].update(stage="closed",outcome="closed",sent_ns=None)
        self.assertEqual(M.main_service(data,t0)["service"],"inconclusive")
        data[310].update(connected_ns=data[310]["connect_ns"]+10)
        self.assertEqual(M.main_service(data,t0)["service"],"failed")

    def test_replacement_and_no_reconnect(self):
        data=list(denied_frames(True))
        t=START+60*S
        self.assertTrue(M.recreated(data,t)["recovery_15s"])
        data[2]["connected_ns"]=data[2]["attempt_ns"]+2
        self.assertEqual(M.recreated(data,t)["recreated"],"failed")
        for r in data[240:320]:r["outcome"]="timeout"
        self.assertIsNone(M.recreated(data,t)["recovery_ns"])

    def test_enforcer_coverage(self):
        snap,nodes,cluster,images,when=daemon_fixture()
        R.check(snap,nodes,cluster,images,when)
        with self.assertRaisesRegex(ValueError,"service"):
            R.check(dict(snap,service=dict(snap["service"],spec=dict(snap["service"]["spec"],type="LoadBalancer"))),
                    nodes,cluster,images,when)
        snap["enforcers"].pop()
        with self.assertRaisesRegex(ValueError,"coverage"):R.check(snap,nodes,cluster,images,when)

    def test_cost_scope(self):
        inv=R.check(*daemon_fixture())
        roles={"1"*64:dict(kind="engine",unit="decision",container_sha256="b"*64),
               "2"*64:dict(kind="adapter",unit="adapter",container_sha256="c"*64)}
        for unit,items in zip(("controller","enforcer"),(inv[3],inv[2])):
            for _,cid in items.values():
                roles[sha(cid.encode())]=dict(kind="engine",unit=unit,container_sha256=sha(cid.encode()))
        M.cost_scope(roles,"NeuVector","C",inv)
        roles.popitem()
        with self.assertRaisesRegex(ValueError,"cost_unobserved"):
            M.cost_scope(roles,"NeuVector","C",inv)

    def test_meter_never_backfills(self):
        times=iter([10,12,13,S+11,S+11+100_000_001])
        with patch.object(sampling.time,"monotonic_ns",side_effect=lambda:next(times)), \
             patch.object(sampling.time,"time_ns",side_effect=[START-S,START]), \
             patch.object(sampling.time,"sleep"):
            with self.assertRaisesRegex(ValueError,"stale_or_missing"):
                sampling.sample(START,lambda:[dict(process_sha256="a"*64)],self.fail)

    def test_dead_lease_and_bad_labels(self):
        cfg,sign=fixture()
        malformed=sign(START,2)
        with self.assertRaisesRegex(ValueError,"dates"):
            A.verify_record(cfg,malformed,"withdraw",START-EPS)
        pod,_=pod_and_refs("pod-a")
        pod["metadata"]["labels"]["trg32.io/trial"]="nv32-07-2"
        with self.assertRaisesRegex(ValueError,"pod"):A.identity(pod,cfg,"pod-a",ID,NODE)


def rejected_fixture():
    # Deliberately unusable baseline. It exercises only the wire parser and
    # never yields a comparison, a result file, or any real network access.
    peers={role:dict(ip=f"10.2.3.{i}",uid="uid-"+role,name="pod-"+role,node=NODE)
           for i,role in enumerate(M.V.ROLES,1)}
    plan_data=dict(run=ID+"-main",image=PIC,backend="C",duration_s=80,namespace=N,
                   start_ns=START,generation=1,workload_uid="dep-id",assessment_uid="ata-id",peers=peers)
    digest=sha(pack(plan_data))
    files={}
    members={}
    nonce=0
    for role,peer in peers.items():
        rows=[]
        def add(kind,instant,**data):
            e=dict(v=1,seq=len(rows),plan=digest,role=role,kind=kind,stamp=stamps(instant),
                   prev=rows[-1]["hash"] if rows else M.V.ZERO,data=data)
            rows.append(dict(e,hash=sha(pack(e))))
        opening=START-S
        add("open",opening,base=stamps(opening),boot="boot-a",pid=10,start_ticks=1,cpu_ns=1)
        add("ready",opening+1,uid=peer["uid"],node=NODE,ip=peer["ip"],port=8080)
        streams={}
        for i in range(320):
            due=START+i*S//4
            at=due
            for src,dst in M.V.PAIRS:
                if src!=role:continue
                for mode in M.V.MODES:
                    nonce+=1
                    connect=mode=="new" or i==0
                    if connect:streams[dst,mode]=f"{nonce+10000:032x}"
                    msg=dict(uid=peer["uid"],src=src,dst=dst,mode=mode,seq=i,run=plan_data["run"],
                             nonce=f"{nonce:032x}",connection=streams[dst,mode])
                    add("attempt",at,message=msg,begin=stamps(at),due=due)
                    if connect:add("connect",at+1,message=msg,when=stamps(at+1),local_port=23100)
                    add("result",at+2,message=msg,when=stamps(at+2),stage="connect" if connect else "closed",
                        outcome="refused" if connect else "closed",local_port=23100 if connect else None)
                    at+=10
        add("close",START+81*S,previous_rows=len(rows),errors=0,cpu_ns=5)
        files["main-"+role+".jsonl"]=lines(rows)
        members[role]=dict(peer,namespace=N if role=="target" else P,image=PIC,image_id=PIC,
                           container=sha(role.encode()),restart_count=0,ready_ns=opening,alive_until_ns=START+81*S)
    observations=[]
    for i in range(161):
        t=START+i*S//2
        observations.append(dict(seq=i,pods={role:dict(r,code=200,rv="1",ready=True,running=True,deleting=False,
                    before_ns=t,after_ns=t+1) for role,r in members.items()}))
    samples=[stamps(START+(i-480)*S//4) for i in range(801)]
    times=[START+(-10 if i<12 else 80)*S+i*500_000 for i in range(24)]
    phase=dict(plan=plan_data,clocks=[dict(boot="boot-"+x,samples=samples) for x in ("a","b")],
               members=members,observations=observations,
               exchanges=[[stamps(t),stamps(t+2),stamps(t+4)] for t in times])
    return files,phase


class Format(unittest.TestCase):
    def test_wire_reader_rejects_all_unreachable(self):
        files,phase=rejected_fixture()
        params=files.__getitem__,"main",phase,positions()[1],dict(nodes=[NODE,"worker-b"]),dict(Backend="C",Image=PIC)
        trace=M.tcp(*params)
        with self.assertRaisesRegex(ValueError,"baseline"):M.main_service(trace,START+10*S)
        phase["observations"][7]["pods"]["target"]["container"]="x"
        with self.assertRaisesRegex(ValueError,"runtime_gap"):M.runtime(phase["observations"],phase["members"],START)
        files["main-client.jsonl"]=files["main-client.jsonl"].replace(b'"seq":1,',b'"seq":2,',1)
        with self.assertRaisesRegex(ValueError,"chain"):M.tcp(*params)

    def test_censorship_not_a_zero(self):
        def row(place):
            return collections.defaultdict(lambda:1,dict(place,comparison="censored",witness_ok=True,
                                                        recovery_ns=None,restore_to_recovery_ns=None))
        a,b=map(row,positions()[:2])
        result=M.pair_summary(a,b)
        self.assertIsNone(result["nv_minus_trg_recovery_ns"])
        self.assertIn(b"NA",M.csv_bytes([result]))
        a["witness_ok"]=False
        self.assertIsNone(M.pair_summary(a,b)["nv_minus_trg_effective_start_ns"])


if __name__=="__main__":
    unittest.main()
