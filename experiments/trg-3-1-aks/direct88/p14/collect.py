"""AKS P1/P4 collector. One attempt, active B operator, signed local source and passive readers."""
import base64, datetime, gzip, hashlib, http.client, http.server, json, os, re, ssl, subprocess
import sys, threading, time, urllib.parse
from pathlib import Path
from types import SimpleNamespace
sys.path[:0]=[str(Path(__file__).parent),"/p5"]
from observer import SECOND as S, PERIOD, need, pack, stamp, now, wait, image, IDS
from workload import NS, ROLE, WORK, CFG, LABEL, APP, ATA, HERE, params, targets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from replay import clocks, evaluate, follow, valid_control

K=Path("/var/run/secrets/kubernetes.io/serviceaccount")
BASE="/api/v1/namespaces/"+NS+"/"
APPS="/apis/apps/v1/namespaces/"+NS+"/"
DEP=APPS+"deployments/"+WORK
ATA_PATH="/apis/"+ATA+"/namespaces/"+NS+"/artifacttrustassessments/"+WORK
CRI_PIN="e26e780401ee717e3f9d68b213539691f7852e18c1d896a2db60dd6e02c05911"
ROOT=Path("/evidence")
sha=lambda b:hashlib.sha256(b).hexdigest()
b64=lambda b:base64.b64encode(b).decode()


class Api:
    def __init__(self):
        self.ctx=ssl.create_default_context(cafile=str(K/"ca.crt"))
        self.conn=None

    def close(self):
        if self.conn is not None:
            self.conn.close()
            self.conn=None

    def request(self,path,verb="GET",body=None,expect=200):
        if self.conn is None:
            self.conn=http.client.HTTPSConnection("kubernetes.default.svc",443,context=self.ctx,timeout=3)
        try:
            self.conn.request(verb,path,None if body is None else pack(body),headers={
                "Authorization":"Bearer "+(K/"token").read_text().strip(),
                "Content-Type":"application/json-patch+json" if verb=="PATCH" else "application/json"})
            res=self.conn.getresponse()
            raw=res.read()
            need(res.status==expect,"api-"+str(res.status)+"-"+path.split("/")[-1])
            return json.loads(raw)
        except Exception:
            self.conn.close()
            self.conn=None
            raise


class Trial:
    def __init__(self,plan):
        self.p=plan
        self.api=Api()
        self.name="p14-"+plan.attempt
        self.ref=plan.registry+APP
        self.dep,self.ata=targets(plan)
        self.data=dict(plan=vars(plan),nodes={node:dict(frames=[]) for node in plan.nodes},api=[],
                       signed=[],access=[],operator=[],controller_clock=[])
        self.phase="ready"
        self.key=Ed25519PrivateKey.generate()
        self.pub=b64(self.key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        self.journal=(ROOT/"events.jsonl").open("xb")
        self.lock=threading.RLock()
        self.proc=None
        self.errors=[]
        self.latest=None
        self.closing=threading.Event()
        self.ip={}
        self.peers={}
        self.uid=None

    def log(self,key,v):
        with self.lock:
            self.journal.write(pack([key,v])+b"\n")
            self.journal.flush()
            os.fsync(self.journal.fileno())

    def sign(self,state):
        with self.lock:
            if self.latest is not None and self.latest["statement"]["status"]=="revoked":
                return
            a=stamp()
            t=a[1]
            when=time.strftime("%Y-%m-%dT%H:%M:%S",time.gmtime(t//S))+(".%09dZ"%(t%S))
            msg=dict(subject=self.ref,status=state,version=t,issued_at=when,reason="TRG31 laboratory")
            raw=pack(msg)
            value=dict(statement=msg,payload_b64=b64(raw),signature_b64=b64(self.key.sign(raw)),
                       signing_key_b64=self.pub,payload_sha256=sha(raw))
            self.log("signed",value)
            self.latest=value
            self.data["signed"].append([a,stamp(),value])

    def open(self):
        instance=self
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def reply(self,obj):
                b=pack(obj)
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def do_GET(self):
                if self.server.server_port!=18773 or urllib.parse.unquote(self.path)!="/evidence/"+instance.ref:
                    self.send_error(404)
                    return
                a=stamp()
                with instance.lock:
                    current=instance.latest
                self.reply(current)
                instance.data["access"].append([a,stamp(),current["payload_sha256"]])
            def do_POST(self):
                try:
                    node=self.headers["X-Node"]
                    need(self.server.server_port==8079 and node in instance.ip and
                         instance.ip[node]==(self.headers["X-UID"],self.client_address[0]),"sender")
                    n=int(self.headers["Content-Length"])
                    need(0<n<196608,"size")
                    raw=self.rfile.read(n)
                    ts=stamp()
                    kind=self.path[1:]
                    if kind!="offset":
                        item=json.loads(raw)
                        node_data=instance.data["nodes"][node]
                        if kind=="frame":
                            need(item["seq"]==len(node_data["frames"]),"sequence")
                            instance.log(node,item)
                            node_data["frames"].append(item)
                        else:
                            need(kind in ("ready","before","after") and
                                 (kind not in node_data or node_data[kind]==item),"phase")
                            if kind=="ready":
                                need(item["binary_sha256"]==CRI_PIN,"crictl-pin")
                            node_data[kind]=item
                            instance.log(node+"-"+kind,item)
                    self.reply(dict(ts=ts,sha=sha(raw),phase=instance.phase))
                except Exception:
                    self.send_error(409)
        for addr in [("127.0.0.1",18773),("0.0.0.0",8079)]:
            srv=http.server.ThreadingHTTPServer(addr,H)
            threading.Thread(target=srv.serve_forever,daemon=True).start()

    def await_condition(self,fn,seconds,label):
        until=now()+seconds*S
        while not fn():
            self.check()
            need(now()<until,label)
            time.sleep(.2)

    def check(self):
        need(not self.errors,"thread")
        need(self.proc is None or self.proc.poll() is None,"operator-exit")

    def readers(self):
        q=urllib.parse.urlencode(dict(labelSelector=ROLE+"="+self.name))
        for pod in self.api.request(BASE+"pods?"+q)["items"]:
            m,s,v=pod["metadata"],pod["spec"],pod["status"]
            if not v.get("podIP") or not s.get("nodeName"):continue
            node=s["nodeName"]
            need(node in self.p.nodes and not m.get("deletionTimestamp") and
                 s["containers"][0]["image"]==self.p.operator and
                 m["name"]==self.name+"-n"+str(self.p.nodes.index(node)),"reader-identity")
            pair=(m["uid"],v["podIP"])
            need(self.ip.setdefault(node,pair)==pair,"reader-change")
        return len(self.ip)==2

    def clock(self):
        due=now()
        while not self.closing.is_set():
            wait(due)
            self.data["controller_clock"].append(stamp())
            due+=PERIOD

    def start_controller(self):
        self.sign("trusted")
        cm=dict(apiVersion="v1",kind="ConfigMap",immutable=True,metadata=dict(name=CFG,namespace=NS,
            labels={"trg31.io/attempt":self.name}),data=dict(baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=self.pub))
        self.data["source_uid"]=self.api.request(BASE+"configmaps","POST",cm,201)["metadata"]["uid"]
        def renew():
            try:
                while not self.closing.wait(.75):
                    self.sign("trusted")
            except Exception:
                self.errors.append("renew")
        threading.Thread(target=renew,daemon=True).start()
        env={k:os.environ[k] for k in ("PATH","KUBERNETES_SERVICE_HOST","KUBERNETES_SERVICE_PORT")}
        env.update(TRG_TRANSPORT="/evidence/transport.jsonl",TRG_STATUS="/evidence/status.jsonl",
                   TRG_COLLECTOR="/evidence/collector.jsonl",TRG_NAMESPACE=NS,TRG31_NAMESPACE=NS,TRG31_BACKEND="B",TRG31_CILIUM="0",
                   TRG31_ASSESSMENT=WORK,TRG31_WORKLOAD=WORK,TRG31_IMAGE=self.ref)
        binary=Path("/trg-p5")
        pin=Path("/p5/operator.sha256").read_text().strip()
        need(pin=="2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7"
             and sha(binary.read_bytes())==pin,"operator-digest")
        self.data["binary"]=pin
        self.proc=subprocess.Popen([str(binary),"--leader-elect=false","--max-concurrent-reconciles=1",
            "--metrics-bind-address=127.0.0.1:18771","--health-probe-bind-address=127.0.0.1:18772"],
            cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        def read():
            with (ROOT/"operator.log").open("xb") as f:
                for line in self.proc.stdout:
                    f.write(line)
                    if b"trg31_decision" in line:
                        self.data["operator"].append([stamp(),line.decode("utf8","replace")])
        self.logs=threading.Thread(target=read,daemon=True)
        self.logs.start()

    def snapshot(self):
        a=stamp()
        res=self.api.request(BASE+"pods?labelSelector="+urllib.parse.quote(LABEL+"="+WORK,safe=""))
        b=stamp()
        need(not res["metadata"].get("continue") and res["metadata"]["resourceVersion"],"api-truncated")
        pods=[]
        for pod in res["items"]:
            m,s,v=pod["metadata"],pod["spec"],pod["status"]
            con,=s["containers"]
            rs,=m["ownerReferences"]
            need(rs["kind"]=="ReplicaSet" and rs["controller"] and con["image"]==self.ref
                 and con["name"]=="app" and con["command"]==self.dep["spec"]["template"]["spec"]["containers"][0]["command"]
                 and s["terminationGracePeriodSeconds"]==self.dep["spec"]["template"]["spec"]["terminationGracePeriodSeconds"]
                 and m["labels"]["trg31.io/attempt"]==self.name,"pod-drift")
            st=(v.get("containerStatuses") or [{}])[0]
            is_running=v["phase"]=="Running"
            cid=st.get("containerID","").split("://")[-1]
            if is_running:
                need(re.fullmatch("[a-f0-9]{64}",cid) and image(st.get("imageID")) in IDS,"pod-runtime")
            pods.append(dict(uid=m["uid"],cid=cid,running=is_running,rs=rs["uid"],node=s.get("nodeName"),
                 deleting=bool(m.get("deletionTimestamp")),phase=v["phase"],ready=st.get("ready",False),
                 restarts=st.get("restartCount"),image=st.get("imageID")))
        dep=self.api.request(DEP)
        ata=self.api.request(ATA_PATH)
        need(self.uid==[o["metadata"]["uid"] for o in (dep,ata)],"subject-drift")
        s=ata.get("status",{})
        row=dict(a=a,b=b,items=pods,desired=dep["spec"]["replicas"],
                 scale=dep["metadata"].get("annotations",{}).get("trustgap.io/evict-scaled-to-zero"),
                 dep_rv=dep["metadata"]["resourceVersion"],ata_rv=ata["metadata"]["resourceVersion"],
                 status=s.get("trustState"),action=s.get("currentEnforcementAction"),
                 applied=any(v["type"]=="TRG31Applied" and v["status"]=="True" for v in s.get("conditions",[])),
                 status_end=stamp())
        self.data["api"].append(row)
        self.log("api",row)
        return row

    def run(self):
        self.open()
        data=self.data
        nodes=list(data["nodes"].values())
        self.await_condition(self.readers,80,"node-start")
        self.await_condition(lambda:all("ready" in n for n in nodes),40,"reader-start")
        # A discovery connection may expire during the 120 s qualification.
        # Reconnect once at the phase boundary. Never replay a measured request.
        self.api.close()
        self.phase="clock"
        print("P14 CLOCK",flush=True)
        threading.Thread(target=self.clock,daemon=True).start()
        self.await_condition(lambda:all("before" in n and n["frames"] for n in nodes),132,"preclock")
        clocks(data,False)
        for cm in ("trg31-anchor","trg31-decision",CFG):
            self.api.request(BASE+"configmaps/"+cm,expect=404)
        dep,ata=self.api.request(DEP),self.api.request(ATA_PATH)
        need(dep["spec"]["replicas"]==0 and not ata.get("status") and ata["spec"]["artifactRef"]==self.ref
             and dep["spec"]["template"]["metadata"]["labels"]["trg31.io/attempt"]==self.name,"bootstrap")
        self.uid=data["uids"]=[o["metadata"]["uid"] for o in (dep,ata)]
        self.start_controller()
        print("P14 TRUST",flush=True)
        self.await_condition(lambda:self.snapshot()["status"]=="TRUSTED",25,"trust")
        patch=[dict(op="test",path="/metadata/uid",value=self.uid[0]),dict(op="test",path="/spec/replicas",value=0),
               dict(op="replace",path="/spec/replicas",value=2)]
        self.api.request(DEP,"PATCH",patch)
        deadline=now()+70*S
        first=due=now()
        while True:
            wait(due)
            self.check()
            r=self.snapshot()
            if "t0" not in data:
                need(now()<deadline,"baseline")
                if not valid_control(data):
                    first=now()
                elif r["a"][0]-first>=5*S:
                    data["t0"]=stamp()
                    self.sign("revoked")
                    data["commit"]=stamp()
                    print("P14 REVOKED",flush=True)
            else:
                elapsed=(now()-data["t0"][0])/S
                if elapsed>=1 and (follow(data)["done"] or elapsed>=181):
                    break
            due+=PERIOD
            while due<now():
                due+=PERIOD
        self.phase="end"
        self.await_condition(lambda:all("after" in n for n in nodes),12,"reader-finish")
        self.closing.set()
        clocks(data,True)
        return evaluate(data)


def main():
    import dual
    raw=(HERE/"input.json").read_bytes()
    plan=SimpleNamespace(**json.loads(raw))
    need(all(sha((HERE/k).read_bytes())==v for k,v in plan.scripts.items()),"script-drift")
    trial=Trial(plan)
    prefix="p14/"+plan.attempt+"/"
    result=dict(unit=plan.unit,attempt=plan.attempt,status="invalid")
    try:
        dual.put(prefix+"opening.json",pack(dict(input=sha(raw),instance=sha(os.environ["POD_UID"].encode()))))
        result=trial.run()
    except Exception as e:
        result["error"]=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-z0-9-]+",str(e)) else type(e).__name__
        import traceback
        entry=traceback.extract_tb(e.__traceback__)
        result["line"]=entry[-1].lineno
        result["where"]=["%s:%d"%(frame.name,frame.lineno) for frame in entry if frame.filename.endswith("/collect.py")]
        result["stage"]=trial.phase
    finally:
        trial.phase="end"
        trial.closing.set()
        if trial.proc is not None:
            trial.proc.terminate()
            trial.proc.wait(timeout=10)
            trial.logs.join(3)
        trial.journal.close()
        trial.data["instrument"]={}
        for path in ("transport.jsonl","status.jsonl","collector.jsonl"):
            file=ROOT/path
            if file.is_file():
                trial.data["instrument"][path]=file.read_text()
        body=gzip.compress(pack(trial.data),mtime=0)
        with (ROOT/"raw.json.gz").open("xb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        result["raw_sha256"]=dual.put(prefix+"raw.json.gz",body)
        result["result_sha256"]=dual.put(prefix+"result.json",pack(result))
        print(json.dumps(result,sort_keys=True),flush=True)
    return 2 if result["status"]=="invalid" else 0


if __name__=="__main__":
    sys.exit(main())

