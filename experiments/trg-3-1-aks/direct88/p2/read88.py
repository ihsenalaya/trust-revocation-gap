"""P2 direct88. One client, the B controller and two independent server probes."""
import base64
import concurrent.futures
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
import traceback
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"p14")]
import p2analyze as verdict
import collect as c
from observer import SECOND as S, PERIOD, need, pack, stamp, now, wait
from replay import clock_series

NS, WORK = "trg31-hc-a", "p2d-target"
BASE = "/api/v1/namespaces/"+NS+"/"
APPS = "/apis/apps/v1/namespaces/"+NS+"/"
DEP = APPS+"deployments/"+WORK
ATA = "/apis/trust.trustgap.io/v1alpha1/namespaces/"+NS+"/artifacttrustassessments/"+WORK
NET = "/apis/networking.k8s.io/v1/namespaces/"+NS+"/networkpolicies"
NP = "trustgap-quarantine-"+WORK
TAG = "trg31.io/target"
ROLES = ("target","witness")
WITNESS = "mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
PILOT = "/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
BINARY = "2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"


def check_clock(log):
    return clock_series(log)


def log_rows(blob):
    raw = base64.b64decode(blob["b64"], validate=True)
    need(c.sha(raw)==blob["sha256"] and len(raw)==blob["bytes"], "log-sha")
    points, rows = [], []
    for line in raw.splitlines():
        obj = json.loads(line, object_pairs_hook=verdict.unique)
        if set(obj)=={"clock"}:
            points.append(obj["clock"])
        else:
            rows.append(obj)
    return points, rows


def offsets(samples, identity):
    # Server monotonic to client monotonic, measured by bracketed GET /clock.
    need(len(samples)==12, "offset-size")
    for a,b,r in samples:
        need(a[0]<=a[2]<=b[0]<=b[2] and r["mono"][0]<=r["mono"][2]
             and r["uid"]==identity["uid"] and r["clock_id"]==identity["clock_id"], "clock-peer")
    lo=max(a[0]-r["mono"][2] for a,b,r in samples)
    hi=min(b[2]-r["mono"][0] for a,b,r in samples)
    lower=max(a[1]-r["mono"][1] for a,b,r in samples)
    upper=min(b[1]-r["mono"][1] for a,b,r in samples)
    need(lo<=hi and -5_000_000<=lower<=upper<=5_000_000, "clock-offset")
    return [lo,hi,lower,upper]


def signed(d):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pub=Ed25519PublicKey.from_public_bytes(base64.b64decode(d["public"],validate=True))
    docs={}
    rev=[]
    last=0
    for a,b,v in d["signed"]:
        raw=base64.b64decode(v["payload_b64"],validate=True)
        pub.verify(base64.b64decode(v["signature_b64"],validate=True),raw)
        s=v["statement"]
        h=c.sha(raw)
        need(pack(s)==raw and h==v["payload_sha256"] and v["signing_key_b64"]==d["public"]
             and s["version"]==a[1] and last<a[1]<=b[1] and s["subject"]==d["plan"]["ref"]
             and s["status"] in ("trusted","revoked"), "signed-source")
        if s["status"]=="revoked":
            rev.append([a[0],b[2]])
        elif rev:
            need(a[0]>=d["grant"][0], "early-release")
        docs[h]=s["status"]
        last=a[1]
    need(all(h in docs for a,b,h in d["access"]), "unknown-read")
    observed=[(a[0],b[2],docs[h]) for a,b,h in d["access"]]
    need(any(s=="trusted" and b<d["t0"][0] for a,b,s in observed), "initial-trust")
    if d["plan"]["arm"]=="quarantine":
        need(rev==[d["t0"]] and d["grant"][0]>=d["t0"][1]+60*S, "revocation")
        need(any(s=="revoked" and a>=d["t0"][0] and b<d["grant"][0] for a,b,s in observed)
             and any(s=="trusted" and a>=d["grant"][0] for a,b,s in observed), "source-read")
    else:
        need(not rev and "grant" not in d, "control-changed")


def audit(d):
    p=d["plan"]
    need(d["binary"]==BINARY and p["ref"].endswith(PILOT) and
         verdict.PLAN[p["unit"]]==(p["arm"],p["placement"]), "provenance")
    signed(d)
    events=d["api"]
    before=[r for r in events if r["end"]<d["t0"][0]]
    need(before and before[-1]["status"]=="TRUSTED" and before[-1]["applied"]
         and not any(r["policy"] for r in before), "initial-state")
    if p["arm"]=="quarantine":
        need(any(r["status"]=="REVOKED" and r["action"]=="quarantine" and r["applied"]
                 and d["t0"][1]<=r["start"]<d["grant"][0] for r in events), "no-revoked")
        need(events[-1]["status"]=="TRUSTED" and events[-1]["applied"], "no-trusted")
    else:
        need(all(r["status"]=="TRUSTED" for r in events), "control-state")
    policy=removal=None
    for a,b in zip(events,events[1:]):
        if not a["policy"] and b["policy"]:
            need(policy is None,"policy-recreated")
            policy=[a["start"],b["policy_end"]]
        elif a["policy"] and not b["policy"]:
            need(removal is None,"policy-withdrawal")
            removal=[a["start"],b["policy_end"]]
    identities=d["identities"]
    need(len(set(r["policy"] for r in events if r["policy"]))<=1 and
         all(r["pods"]==identities for r in events), "identity-drift")
    spans={"client":check_clock(d["controller_clock"])}
    measured={}
    rows=[]
    for role in ROLES:
        peer=identities[role]
        points,items=log_rows(d["logs"]["after"][role])
        earlier,pre=log_rows(d["logs"]["before"][role])
        need(points[:len(earlier)]==earlier and items[:len(pre)]==pre, "log-rotation")
        check_clock(earlier)
        spans[role]=check_clock(points)
        need(peer["clock_id"]==identities["witness"]["clock_id"],"cross-node-clock")
        bounds=[offsets(d["offsets"]["before"][role],peer),
                offsets(d["offsets"]["after"]["witness"],identities["witness"])]
        measured[role]=bounds
        lo=min(x[0] for x in bounds)
        hi=max(x[1] for x in bounds)
        # Keep uncertainty from the observed relative clock spans.
        margin=spans["client"]+spans[role]
        for r in items:
            need(r["flow"]==role+"_health" and r["observer_uid"]==peer["uid"]
                 and r["node"]==p["target_node"] and r["clock_id"]==peer["clock_id"],"local-health")
            rows.append(dict(r,**{k:[r[k+"_mono_ns"]+lo-margin,r[k+"_mono_ns"]+hi+margin]
                                  for k in ("start","end")}))
    for r in d["client"]:
        peer=identities[r["flow"]]
        need(r["observer_uid"]==d["client_uid"] and r["node"]==p["client_node"]
             and r["dest_uid"]==peer["uid"] and r["dest_ip"]==peer["ip"],"client-peer")
        rows.append(dict(r,**{k:[r[k+"_mono_ns"]]*2 for k in ("start","end")}))
    need(all(r["campaign"]=="trg31-direct88" and r["attempt"]==p["name"] for r in rows),"trace-id")
    out=verdict.evaluate(dict(rows=rows,arm=p["arm"],unit=p["unit"],t0=d["t0"],
                       policy=policy,removal=removal,signed_ok=True,clock_ok=True,identity_ok=True))
    out.update(attempt=p["name"],clock_range_ns=spans,signature_count=len(d["signed"]),
               release_ns=verdict.elapsed(removal,d["t0"]) if removal else None)
    return out


class Trial(c.Trial):
    def __init__(self, p):
        # The inherited signer, operator launcher and bounded API calls are
        # shared with P14. Set the P2 scope only inside this dedicated process.
        c.NS,c.WORK,c.BASE=NS,WORK,BASE
        self.p=p
        self.api=c.Api()
        self.ref,self.name=p.ref,p.name
        self.data=dict(plan=vars(p),client_uid=os.environ["P2_UID"],controller_clock=[],
                       signed=[],access=[],operator=[],api=[],client=[],logs={},offsets={})
        self.key=c.Ed25519PrivateKey.generate()
        self.pub=c.b64(self.key.public_key().public_bytes(c.serialization.Encoding.Raw,c.serialization.PublicFormat.Raw))
        self.data["public"]=self.pub
        self.journal=(c.ROOT/"events.jsonl").open("xb")
        self.lock=threading.RLock()
        self.proc=self.latest=None
        self.errors=[]
        self.closing=threading.Event()
        self.finish=threading.Event()
        self.identities={}
        self.uid=None
        self.policy_uid=None

    def sign(self,state):
        with self.lock:
            if not self.closing.is_set():
                super().sign(state)

    def open(self):
        outer=self
        class H(c.http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def do_GET(self):
                if c.urllib.parse.unquote(self.path)!="/evidence/"+outer.ref:
                    self.send_error(404)
                    return
                a=stamp()
                with outer.lock:
                    current=outer.latest
                b=pack(current)
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                outer.data["access"].append([a,stamp(),current["payload_sha256"]])
        self.source=c.http.server.ThreadingHTTPServer(("127.0.0.1",18773),H)
        threading.Thread(target=self.source.serve_forever,daemon=True).start()

    def get(self,path):
        try:
            return self.api.request(path)
        except (OSError,http.client.HTTPException):
            self.api=c.Api()
            return self.api.request(path)

    def state(self):
        ata=self.get(ATA)
        need(ata["metadata"]["uid"]==self.uid[1] and ata["spec"]["artifactRef"]==self.ref,
             "assessment-drift")
        s=ata.get("status",{})
        return dict(status=s.get("trustState"),action=s.get("currentEnforcementAction"),
                    applied=any(v["type"]=="TRG31Applied" and v["status"]=="True"
                        for v in s.get("conditions",[])),rv=ata["metadata"]["resourceVersion"])

    def servers(self):
        listing=self.get(BASE+"pods")
        need(not listing["metadata"].get("continue"),"truncated")
        current={}
        for pod in listing["items"]:
            m,s,v=pod["metadata"],pod["spec"],pod["status"]
            labels=m.get("labels",{})
            ours=labels.get("trg31.io/p2-attempt")==self.name
            if not ours:
                need(labels.get(TAG)!=WORK, "foreign-target")
                continue
            role=labels["trg31.io/p2-role"]
            need(role in ROLES and role not in current and not m.get("deletionTimestamp")
                 and (labels.get(TAG)==WORK)==(role=="target"),"pod-membership")
            st=(v.get("containerStatuses") or [{}])[0]
            if not st.get("state",{}).get("running") or not v.get("podIP"):
                return None
            if not self.identities and not st.get("ready"):
                return None
            con,=s["containers"]
            expected=self.ref if role=="target" else WITNESS
            owner,=m["ownerReferences"]
            need(st["restartCount"]==0 and con["image"]==expected and
                 st["imageID"] and st["containerID"] and owner["controller"] and owner["kind"]=="ReplicaSet"
                 and s["nodeName"]==self.p.target_node and con["command"][-1]==role,"image-or-node")
            current[role]=dict(uid=m["uid"],ip=v["podIP"],name=m["name"],image=st["imageID"],
                               cid=st["containerID"],rs=owner["uid"],rs_name=owner["name"])
        if set(current)!=set(ROLES):
            return None
        if not self.identities:
            for role,peer in current.items():
                rs=self.get(APPS+"replicasets/"+peer["rs_name"])
                parent,=rs["metadata"]["ownerReferences"]
                need(rs["metadata"]["uid"]==peer["rs"] and parent["kind"]=="Deployment"
                     and parent["controller"] and parent["name"]==(WORK if role=="target" else self.name+"-w")
                     and (role!="target" or parent["uid"]==self.uid[0]),"replicaset")
                peer["clock_id"]=self.sync(peer)[0][2]["clock_id"]
            self.identities=self.data["identities"]=current
        for role,peer in current.items():
            peer["clock_id"]=self.identities[role]["clock_id"]
        need(current==self.identities,"pod-drift")
        return current

    def sync(self,peer):
        samples=[]
        for _ in range(12):
            h=http.client.HTTPConnection(peer["ip"],8080,timeout=1)
            try:
                a=stamp()
                h.request("GET","/clock",headers={"Connection":"close"})
                r=h.getresponse()
                raw=r.read(1025)
                b=stamp()
                need(r.status==200 and len(raw)<=1024,"clock-status")
                item=json.loads(raw)
                need(item["uid"]==peer["uid"],"clock-uid")
                samples.append([a,b,item])
            finally:
                h.close()
        return samples

    def logs_for(self,stage):
        result=self.data["logs"][stage]={}
        for role,peer in self.identities.items():
            path=BASE+"pods/"+peer["name"]+"/log?container=app"
            con=http.client.HTTPSConnection("kubernetes.default.svc",443,context=self.api.ctx,timeout=5)
            try:
                con.request("GET",path,headers={"Authorization":"Bearer "+(c.K/"token").read_text().strip()})
                res=con.getresponse()
                raw=res.read(4<<20)
                out=dict(b64=c.b64(raw),sha256=c.sha(raw),bytes=len(raw),code=res.status)
                self.log("server-"+stage+"-"+role,out)
                result[role]=out
            finally:
                con.close()
        need(all(v["code"]==200 for v in result.values()),"health-log-api")

    def snapshot(self):
        a=now()
        listing=self.get(NET+"?fieldSelector=metadata.name%3D"+NP)
        end=now()
        need(not listing["metadata"].get("continue"),"truncated-policy")
        policy=None
        if listing["items"]:
            np,=listing["items"]
            m,s=np["metadata"],np["spec"]
            ref,=m["ownerReferences"]
            need(m["name"]==NP and m["namespace"]==NS and ref["uid"]==self.uid[1] and
                 ref["kind"]=="ArtifactTrustAssessment" and ref["controller"] and
                 s["podSelector"]=={"matchLabels":{TAG:WORK}} and
                 sorted(s["policyTypes"])==["Egress","Ingress"] and
                 not s.get("ingress") and not s.get("egress"),"policy-drift")
            policy=m["uid"]
            self.policy_uid=self.policy_uid or policy
            need(self.policy_uid==policy,"policy-replaced")
            if "policy" not in self.data:
                self.data["policy"]=np
                self.log("policy",np)
        pods=self.servers()
        need(pods,"server-stopped")
        row=dict(start=a,policy_end=end,policy=policy,pods=pods,**self.state(),end=now())
        self.data["api"].append(row)
        self.log("api",row)
        return row

    def tick(self):
        points=self.data["controller_clock"]
        points.append(stamp())
        while not self.closing.is_set():
            wait(points[0][0]+len(points)*PERIOD)
            points.append(stamp())

    def client(self):
        import p2
        try:
            ctx=p2._environment("client")
            need(ctx["node"]==self.p.client_node and ctx["observer_uid"]==os.environ["POD_UID"],"client")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                start=now()
                i=0
                while not self.finish.is_set():
                    due=start+i*PERIOD
                    wait(due)
                    requests=[pool.submit(p2.probe,ctx,i,k,v["ip"],v["uid"]) for k,v in self.identities.items()]
                    for item in concurrent.futures.as_completed(requests):
                        r=item.result()
                        r["scheduling_lag_ns"]=r["start_mono_ns"]-due
                        self.data["client"].append(r)
                        self.log("http",r)
                    i=max(i+1,(now()-start+PERIOD-1)//PERIOD)
        except Exception as e:
            self.errors.append(type(e).__name__)

    def release(self):
        with self.lock:
            need(self.latest["statement"]["status"]=="revoked" and "grant" not in self.data,"grant-state")
            prior=self.latest
            self.latest=None
            try:
                self.sign("trusted")
            except Exception:
                self.latest=prior
                raise
            a,b,_=self.data["signed"][-1]
            self.data["grant"]=[a[0],b[2]]

    def measure_to(self,limit):
        due=now()
        while now()<limit:
            self.check()
            self.snapshot()
            due+=PERIOD
            wait(min(limit,due))

    def run(self):
        d=self.data
        self.open()
        for cm in ("trg31-anchor","trg31-decision",c.CFG):
            self.api.request(BASE+"configmaps/"+cm,expect=404)
        need(not self.get(NET+"?fieldSelector=metadata.name%3D"+NP)["items"],"policy-exists")
        dep,ata=self.get(DEP),self.get(ATA)
        need(dep["spec"]["replicas"]==0 and not ata.get("status")
             and ata["spec"]["artifactRef"]==self.ref
             and dep["spec"]["template"]["metadata"]["labels"]["trg31.io/p2-attempt"]==self.name,
             "bootstrap")
        self.uid=d["uids"]=[o["metadata"]["uid"] for o in (dep,ata)]
        self.start_controller()
        print("P2 TRUST",flush=True)
        def trusted():
            v=self.state()
            return v["status"]=="TRUSTED" and v["applied"]
        self.await_condition(trusted,30,"trust")
        patch=[dict(op="test",path="/metadata/uid",value=self.uid[0]),
               dict(op="test",path="/spec/replicas",value=0),
               dict(op="replace",path="/spec/replicas",value=1)]
        self.api.request(DEP,"PATCH",patch)
        self.await_condition(self.servers,80,"servers")
        print("P2 CLOCK",flush=True)
        self.ticker=threading.Thread(target=self.tick,daemon=True)
        self.ticker.start()
        self.api.close()
        self.await_condition(lambda:len(d["controller_clock"])>=481,130,"clock")
        check_clock(d["controller_clock"][:])
        self.logs_for("before")
        for role in ROLES:
            points,rows=log_rows(d["logs"]["before"][role])
            check_clock(points)
            need(len(rows)>=5 and all(x["status"]=="OK" for x in rows[-5:]),"server-health")
        d["offsets"]["before"]={k:self.sync(v) for k,v in self.identities.items()}
        for k,v in self.identities.items():
            offsets(d["offsets"]["before"][k],v)
        self.api=c.Api()
        need(self.servers() and trusted(),"cold-api")
        self.probes=threading.Thread(target=self.client,daemon=True)
        self.probes.start()
        self.measure_to(now()+5*S)
        need(not self.policy_uid and trusted() and all(
            len(rows:=[r for r in d["client"] if r["flow"]==k][-5:])==5 and
            all(r["status"]=="OK" for r in rows) for k in ROLES),"http-baseline")
        if self.p.arm=="quarantine":
            with self.lock:
                self.sign("revoked")
                a,b,_=d["signed"][-1]
                d["t0"]=[a[0],b[2]]
        else:
            t=stamp()
            d["t0"]=[t[0],t[2]]
        print("P2",self.p.arm.upper(),flush=True)
        self.measure_to(d["t0"][1]+60*S+PERIOD)
        if self.p.arm=="quarantine":
            self.snapshot()
            self.release()
            print("P2 REAUTHORIZE",flush=True)
            until=now()+20*S
            while now()<until:
                self.check()
                r=self.snapshot()
                if not r["policy"] and r["status"]=="TRUSTED" and r["applied"]:
                    break
                time.sleep(.15)
            self.measure_to(now()+15*S+PERIOD)
        self.finish.set()
        self.probes.join(3)
        need(not self.probes.is_alive(),"probe-worker")
        self.check()
        d["offsets"]["after"]={"witness":self.sync(self.identities["witness"])}
        self.logs_for("after")
        self.snapshot()
        self.check()


def main():
    import dual
    raw=(HERE/"trial.json").read_bytes()
    p=SimpleNamespace(**json.loads(raw,object_pairs_hook=verdict.unique))
    need(all(c.sha((HERE/k).read_bytes())==v for k,v in p.pins.items()), "script-drift")
    need(re.fullmatch(r"p2r[0-9]{2}a[0-9]{2}",p.name) and p.ref.endswith(PILOT)
         and verdict.PLAN[p.unit]==(p.arm,p.placement) and p.name==os.environ["P2_ATTEMPT"]
         and p.client_node==os.environ["P2_NODE"] and os.environ["P2_CAMPAIGN"]=="trg31-direct88"
         and (p.client_node==p.target_node)==(p.placement=="intra"),"plan")
    trial=Trial(p)
    prefix="d88p2/"+p.name+"/"
    result=dict(unit=p.unit,attempt=p.name,status="invalid",scope="HTTP_ONLY",attribution="INCONCLUSIVE")
    try:
        dual.put(prefix+"opening.json",pack(dict(input=c.sha(raw),instance=c.sha(os.environ["POD_UID"].encode()))))
        trial.run()
        result['collected']=True
    except Exception as e:
        result["error"]=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-zA-Z0-9_-]+",str(e)) else type(e).__name__
        result["line"]=traceback.extract_tb(e.__traceback__)[-1].lineno
    finally:
        trial.finish.set()
        if hasattr(trial,"probes"):
            trial.probes.join(3)
        if trial.latest and trial.latest["statement"]["status"]=="revoked" and trial.proc:
            try:
                trial.release()
                trial.await_condition(lambda:trial.state()["status"]=="TRUSTED",15,"emergency-grant")
            except Exception:
                result["release_unconfirmed"]=True
        if trial.identities and "after" not in trial.data["logs"]:
            try:
                trial.logs_for("interrupted")
            except Exception:
                result["missing_logs"]=True
        trial.closing.set()
        if trial.proc is not None:
            trial.proc.terminate()
            try:
                trial.proc.wait(timeout=10)
            except c.subprocess.TimeoutExpired:
                trial.proc.kill()
                trial.proc.wait()
            trial.logs.join(3)
        if hasattr(trial,"source"):
            trial.source.shutdown()
        if hasattr(trial,"ticker"):
            trial.ticker.join(2)
        with trial.lock:
            trial.journal.close()
        trial.data["instrument"]={}
        for path in ("transport.jsonl","status.jsonl","collector.jsonl","operator.log"):
            file=c.ROOT/path
            if file.is_file():
                trial.data["instrument"][path]=c.b64(file.read_bytes())
        if result.pop("collected",False):
            try:
                need(not trial.errors and not trial.logs.is_alive() and not trial.ticker.is_alive(),"thread")
                result=audit(trial.data)
            except Exception as e:
                result["error"]=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-zA-Z0-9_-]+",str(e)) else type(e).__name__
                result["line"]=traceback.extract_tb(e.__traceback__)[-1].lineno
        body=gzip.compress(pack(trial.data),mtime=0)
        with (c.ROOT/"raw.json.gz").open("xb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        result["raw_sha256"]=dual.put(prefix+"raw.json.gz",body)
        result["retry_of"]=getattr(p,"retry_of",None)
        result["result_sha256"]=dual.put(prefix+"result.json",pack(result))
        print(json.dumps(result,sort_keys=True),flush=True)
    return 2 if result["status"]=="invalid" else 0


if __name__=="__main__":
    if len(sys.argv)==3:
        raw=Path(sys.argv[1]).read_bytes()
        need(c.sha(raw)==sys.argv[2],"sha")
        report=audit(json.loads(gzip.decompress(raw),object_pairs_hook=verdict.unique))
        print(json.dumps(report,sort_keys=True))
        sys.exit(2 if report["status"]=="invalid" else 0)
    need(len(sys.argv)==1,"arguments")
    sys.exit(main())
