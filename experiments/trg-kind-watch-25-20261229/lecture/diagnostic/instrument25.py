"""Diagnostic réseau autonome du cycle de vie des huit watches. Réservé à la phase instrument."""
import concurrent.futures
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import sys
import threading
import time
import types
import uuid

KEYS = ("pods", "deployments", "replicasets", "ceps", "policies", "ata", "cnp", "ccnp")
MARK = "trg.watch/diagnostic"
INERT = "trg.watch/never"
now = time.time_ns
clock = time.monotonic
SERVER = """
import http.server,os
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        uid=os.environ["MY_UID"].encode()
        self.send_response(200)
        self.send_header("Content-Length",str(len(uid)))
        self.end_headers()
        self.wfile.write(uid)
    def log_message(self,*args): pass
http.server.HTTPServer(("",8080),Handler).serve_forever()
"""
CLIENT = """
import http.client,os,sys,time,json
for index in range(600):
    entry=dict(seq=index,start_ns=time.time_ns(),client=os.environ["MY_UID"])
    conn=http.client.HTTPConnection(sys.argv[1],8080,timeout=1)
    try:
        conn.request("GET","/")
        resp=conn.getresponse()
        entry.update(code=resp.status,server=resp.read(100).decode("ascii"))
    except Exception as exc:
        entry.update(error=type(exc).__name__)
    finally:
        conn.close()
    print(json.dumps(dict(entry,end_ns=time.time_ns())),flush=True)
    time.sleep(.25)
"""


def require(value, reason):
    if not value:
        raise ValueError(reason)


def getuid(obj):
    uid = obj["metadata"]["uid"]
    require(isinstance(uid, str) and uid, "uid")
    return uid


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, allow_nan=False, separators=(",",":"))
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())


def delete(path, uid):
    body = dict(apiVersion="v1", kind="DeleteOptions", preconditions={"uid":uid})
    return json.loads(lab.k("delete", "--raw="+path, "-f", "-", body=body))


class Target:
    def __init__(self, path):
        self.path = path
        tag = uuid.uuid4().hex[:16]
        self.ns = "trg-diag-"+tag
        self.labels = {lab.L:lab.C, MARK:tag}
        self.uid = None
        self.cfg = json.loads(p2_images.LOCK.read_bytes())
        self.image = p2_images.verified(self.cfg, "other")["artifact_ref"]
        self.pods = {}
        self.objects = {}

    def check(self):
        ns = lab.get("ns", self.ns)
        require(getuid(ns) == self.uid and ns["status"]["phase"]=="Active"
                and self.labels.items() <= ns["metadata"]["labels"].items(), "namespace ownership")

    def create(self, obj):
        self.check()
        rec = json.loads(lab.k("create", "-f", "-", "-o", "json", body=obj))
        require(rec["kind"] == obj["kind"] and getuid(rec)
                and rec["metadata"]["name"] == obj["metadata"]["name"]
                and rec["metadata"]["namespace"] == self.ns
                and self.labels.items() <= rec["metadata"]["labels"].items(), "creation")
        self.objects[getuid(rec)] = rec
        return rec

    def begin(self):
        obj = dict(apiVersion="v1", kind="Namespace", metadata=dict(name=self.ns, labels=self.labels))
        ns = json.loads(lab.k("create", "-f", "-", "-o", "json", body=obj))
        require(ns["metadata"]["name"]==self.ns and self.labels.items() <= ns["metadata"]["labels"].items(),
                "unexpected namespace")
        self.uid = getuid(ns)
        save(self.path/"namespace.json", ns)
        self.check()
        # Aucune liaison de rôle, aucun token, aucun opérateur.
        service = dict(apiVersion="v1",kind="ServiceAccount",automountServiceAccountToken=False,
                       metadata=dict(name="diagnostic",namespace=self.ns,labels=self.labels))
        self.create(service)
        quota = dict(apiVersion="v1",kind="ResourceQuota",
                     metadata=dict(name="bounds",namespace=self.ns,labels=self.labels),
                     spec={"hard":{"pods":"3","limits.cpu":"500m","limits.memory":"384Mi",
                                   "persistentvolumeclaims":"0","services.loadbalancers":"0"}})
        self.create(quota)

    def workload(self, role, address=None):
        labels = {**self.labels, "trg.watch/role":role}
        metadata = dict(name=role, namespace=self.ns, labels=labels)
        command = ["python3","-I","-B","-u","-c",CLIENT if address else SERVER]
        if address:
            command.append(address)
        container = dict(name=role,image=self.image,imagePullPolicy="Never",command=command,
                         env=[dict(name="MY_UID",valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid")))],
                         resources=dict(requests={"cpu":"25m","memory":"32Mi"},
                                        limits={"cpu":"150m","memory":"96Mi"}),
                         securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,
                                              capabilities={"drop":["ALL"]}))
        if not address:
            container["readinessProbe"] = dict(httpGet=dict(path="/",port=8080),periodSeconds=2,timeoutSeconds=1)
        spec = dict(containers=[container],serviceAccountName="diagnostic",automountServiceAccountToken=False,
                    terminationGracePeriodSeconds=1,enableServiceLinks=False,
                    nodeSelector={"kubernetes.io/hostname":lab.NAME+("-worker2" if address else "-worker")},
                    securityContext=dict(runAsNonRoot=True,runAsUser=65532,seccompProfile=dict(type="RuntimeDefault")))
        if address:
            spec.update(restartPolicy="Never",activeDeadlineSeconds=180)
            return self.create(dict(apiVersion="v1",kind="Pod",metadata=metadata,spec=spec))
        template = dict(metadata=dict(labels=labels),spec=spec)
        return self.create(dict(apiVersion="apps/v1",kind="Deployment",metadata=metadata,
                                spec=dict(replicas=1,selector=dict(matchLabels=labels),template=template)))

    def ready(self, role, owner):
        limit = clock()+45
        while clock()<limit:
            items = live.get(live.api_paths(self.ns)["pods"])["items"]
            found = [i for i in items if i["metadata"]["labels"].get("trg.watch/role")==role]
            if len(found)==1 and any(x.get("ready") for x in found[0]["status"].get("containerStatuses",[])):
                pod = found[0]
                if role=="server":
                    [rs] = live.get(live.api_paths(self.ns)["replicasets"])["items"]
                    require(rs["metadata"]["ownerReferences"][0]["uid"]==getuid(owner)
                            and pod["metadata"]["ownerReferences"][0]["uid"]==getuid(rs), "deployment chain")
                    self.rs = rs
                else:
                    require(getuid(pod)==getuid(owner), "client UID")
                [status] = pod["status"]["containerStatuses"]
                p2_images.verified(self.cfg,"other",status["imageID"])
                require(not status["restartCount"] and self.labels.items() <= pod["metadata"]["labels"].items()
                        and pod["spec"]["containers"][0]["image"]==self.image
                        and pod["spec"]["nodeName"]==lab.NAME+("-worker" if role=="server" else "-worker2"),
                        "unexpected pod")
                self.pods[role]=pod
                return pod["status"]["podIP"]
            time.sleep(.3)
        raise TimeoutError("readiness")

    def provision(self):
        self.dep=self.workload("server")
        ip=self.ready("server",self.dep)
        self.ready("client",self.workload("client",ip))
        limit=clock()+20
        while clock()<limit:
            ceps=live.get(live.api_paths(self.ns)["ceps"])["items"]
            if len(ceps)==2 and all(x.get("status",{}).get("state")=="ready" for x in ceps):
                require({x["metadata"]["ownerReferences"][0]["uid"] for x in ceps}
                        =={getuid(p) for p in self.pods.values()},"CEP ownership")
                self.ceps=ceps
                save(self.path/"objects.json",dict(deployment=self.dep,rs=self.rs,pods=self.pods,ceps=ceps))
                return
            time.sleep(.3)
        raise TimeoutError("CEP")

    def policy(self, name):
        self.check()
        pods=live.get(live.api_paths(self.ns)["pods"])["items"]
        require({getuid(x) for x in pods}=={getuid(x) for x in self.pods.values()} and
                all(INERT not in x["metadata"]["labels"] for x in pods),"nonempty selection")
        policy=dict(apiVersion="networking.k8s.io/v1",kind="NetworkPolicy",
                    metadata=dict(namespace=self.ns,name=name,labels=self.labels),
                    spec=dict(policyTypes=["Ingress"],podSelector=dict(matchLabels={INERT:self.labels[MARK]})))
        first=now()
        created=self.create(policy)
        uid=getuid(created)
        start=now()
        self.check()
        patch=[dict(op="test",path="/metadata/uid",value=uid),
               dict(op="add",path="/metadata/labels/trg.watch~1step",value="patched")]
        modified=json.loads(lab.k("-n",self.ns,"patch","networkpolicy",name,"--type=json",
                                  "-p",json.dumps(patch),"-o","json"))
        require(getuid(modified)==uid and modified["spec"]==created["spec"]==policy["spec"]
                and modified["metadata"]["labels"]["trg.watch/step"]=="patched","patch identity")
        time.sleep(1.3)
        self.check()
        path=live.api_paths(self.ns)["policies"]+"/"+name
        require(getuid(live.get(path))==uid,"delete identity")
        stop=now()
        response=delete(path,uid)
        limit=clock()+8
        while live.get(live.api_paths(self.ns)["policies"])["items"]:
            require(clock()<limit,"policy still present")
            time.sleep(.15)
        return dict(first_ns=first,created=created,start_ns=start,patched=modified,stop_ns=stop,
                    delete_uid=uid,response=response,removed_ns=now())

    def logs(self):
        self.check()
        client=lab.get("pod","client","-n",self.ns)
        require(getuid(client)==getuid(self.pods["client"]),"client replaced")
        output=lab.k("logs","-n",self.ns,"client","-c","client","--tail=-1")
        with (self.path/"traffic.jsonl").open("xb") as f:
            f.write(output)
            f.flush()
            os.fsync(f.fileno())

    def cleanup(self):
        lab.identity()
        self.check()
        for resource in ("pods","deployments","replicasets","networkpolicies","resourcequotas"):
            for obj in lab.get(resource,"-n",self.ns)["items"]:
                require(self.labels.items()<=obj["metadata"].get("labels",{}).items(),"unowned resource")
        for resource in ("artifacttrustassessments","ciliumnetworkpolicies"):
            require(not lab.get(resource,"-n",self.ns)["items"],"unexpected assessment or CNP")
        self.check()
        response=delete("/api/v1/namespaces/"+self.ns,self.uid)
        limit=clock()+90
        while lab.k("get","ns",self.ns,"--ignore-not-found","-o","name").strip():
            require(clock()<limit,"namespace removal timeout")
            time.sleep(.5)
        save(self.path/"cleanup.json",dict(uid=self.uid,removed=True,response=response,end_ns=now()))


class WriteGate:
    """Pause only our policy writer. The 2.5 segment and the underlying fsync remain unchanged."""
    def __init__(self, base, mode):
        self.target=base/"watch-policies.jsonl"
        self.mode=mode
        self.ready=threading.Event()
        self.entered=threading.Event()
        self.release=threading.Event()
        self.trace={}

    def pause(self):
        self.trace["gate_ns"]=now()
        self.entered.set()
        require(self.release.wait(6),"signal deadline")
        self.trace["release_ns"]=now()

    @contextlib.contextmanager
    def install(self):
        prior=lab.write
        gate=self
        class PausedPath(type(Path())):
            @contextlib.contextmanager
            def open(self,*args,**kwargs):
                with super().open(*args,**kwargs) as actual:
                    def flush():
                        actual.flush()
                        gate.pause()
                    yield types.SimpleNamespace(write=actual.write,flush=flush,fileno=actual.fileno)
        def hooked(path, part):
            if path!=self.target or self.trace or not self.ready.is_set() or part["rc"] or part["final"]:
                return prior(path,part)
            self.trace.update(seq=part["seq"],end_ns=part["end_ns"],enter_ns=now())
            prior(PausedPath(path) if self.mode=="persistance" else path,part)
            self.trace["durable_ns"]=now()
            if self.mode=="fin":
                self.pause()
            self.trace["exit_ns"]=now()
        lab.write=hooked
        try:
            yield
        finally:
            lab.write=prior


@contextlib.contextmanager
def interrupted(ns, trace):
    """Terminate a single real watch response on loopback. No other socket is touched."""
    prior=live.http
    route=live.api_paths(ns)["policies"]+"?"
    class LocalCut(http.client.HTTPConnection):
        def request(self, method, url, *args, **kwargs):
            self.eligible=(method=="GET" and self.host=="127.0.0.1" and self.port==18770
                           and url.startswith(route) and "watch=true" in url)
            return super().request(method,url,*args,**kwargs)
        def getresponse(self):
            response=super().getresponse()
            if self.eligible and not trace:
                require(response.status==200,"watch not open")
                conn=response.fp.raw._sock
                require(conn.getpeername()==("127.0.0.1",18770),"cut not on dedicated proxy")
                trace.update(status=response.status,connected_ns=now())
                time.sleep(.15)
                conn.shutdown(socket.SHUT_RDWR)
                trace["shutdown_ns"]=now()
            return response
    live.http=types.SimpleNamespace(client=types.SimpleNamespace(HTTPConnection=LocalCut))
    try:
        yield
    finally:
        live.http=prior


def watch_cycle(target, mode):
    path=target.path/mode
    path.mkdir()
    routes=live.api_paths(target.ns)
    require(set(routes)==set(KEYS),"watch set")
    initial={key:live.get(routes[key]) for key in KEYS}
    require(not any(initial[k]["items"] for k in ("ata","cnp","ccnp","policies")),"foreign policy")
    if mode=="fin":
        require(not any(v["items"] for v in initial.values()),"unexpected workload")
    save(path/"initial.json",initial)
    stop=live.WatchStop()
    gate=WriteGate(path,mode)
    trace={}
    ctx=interrupted(target.ns,trace) if mode=="rupture" else gate.install()
    records=dict(mode=mode,start_ns=now(),gate=gate.trace,cut=trace)
    with ctx, concurrent.futures.ThreadPoolExecutor(max_workers=len(KEYS)) as pool:
        jobs={}
        try:
            for k in KEYS:
                jobs[k]=pool.submit(live.resource_watch,path,k,target.ns,initial[k]["metadata"]["resourceVersion"],stop)
            if mode=="rupture":
                jobs["policies"].result(timeout=12)
                require("shutdown_ns" in trace,"missing client interruption")
            else:
                if mode=="fin":
                    target.provision()
                deadline=clock()+20
                while True:
                    output=lab.k("logs","-n",target.ns,"client","-c","client","--tail=12")
                    recent=[json.loads(line)for line in output.splitlines()]
                    recent=[x for x in recent if x["start_ns"]>=records["start_ns"]]
                    if len(recent)>=5 and all(x.get("code")==200 and x.get("server")==getuid(target.pods["server"])
                          and x["client"]==getuid(target.pods["client"]) for x in recent[-5:]):
                        break
                    require(clock()<deadline,"missing HTTP baseline")
                    time.sleep(.45)
                records["policy"]=target.policy("inert-"+mode)
                gate.ready.set()
                require(gate.entered.wait(13),"policy persistence not reached")
        finally:
            stop.set()
            gate.release.set()
            joined=watch25.finish(list(jobs.values()),stop)
            records.update(boundary=stop.boundary,signal=stop.signal,joined=joined)
            save(path/"timing.json",records)
    final={key:live.get(routes[key]) for key in KEYS}
    save(path/"final.json",final)
    result={}
    for k in KEYS:
        file=path/("watch-"+k+".jsonl")
        raw=file.read_bytes()
        require(raw.endswith(b"\n"),"truncated segment file")
        parts=list(map(json.loads,raw.splitlines()))
        require(parts and parts[-1]["end_ns"]<=joined,"worker completion")
        try:
            proof=watch25.verify_segments(parts,initial[k]["metadata"]["resourceVersion"],stop.boundary,stop.signal)
        except ValueError:
            require(mode=="rupture" and k=="policies" and parts[-1]["rc"]!=0 and parts[-1].get("error"),
                    "unexpected interrupted watch")
            proof={"rejected":True,"error":parts[-1]["error"]}
        else:
            require(mode!="rupture" or k!="policies","loss silently accepted")
        result[k]=dict(proof,sha256=sha(file))
    save(path/"verification.json",result)
    watch25.durable_directory(path)
    print(mode,"completed",flush=True)


def main(root, run_id):
    global lab, live, watch25, p2_images
    require(root.is_absolute() and root.resolve()==root and root.name=="continuation"
            and root.parent.parent.name=="instrument" and re.fullmatch(r"[a-z][a-z0-9-]{1,23}",run_id),
            "dedicated instrument copy required")
    require(os.environ.get("TRG_LANE")=="p2" and sys.flags.isolated and sys.flags.dont_write_bytecode
            and sys.version_info[:3]==(3,12,16),"isolated P2 environment required")
    sys.path[:0]=[str(root),str(root.parent/"runtime/deps")]
    from src import lab, p2_live as live, watch25, runner
    from tools import p2_images
    require(lab.ROOT==root==live.ROOT and lab.LANE=="p2" and lab.NAME=="trg-cilium-3b4e2d1"
            and lab.K[1:5]==["--context","kind-"+lab.NAME,"--kubeconfig",str(lab.KCFG)],"explicit lab only")
    with lab.activate():
        lab.verify_inputs()
        protocol=json.loads((root/"protocol.yaml").read_bytes())
        require(protocol["version"]=="2.5-kind" and protocol["stage"]=="frozen"
                and protocol["campaign"]==lab.C and protocol["amendment"]["phase"]=="instrument","protocol")
        require(not runner.validate(runner.journal())[1],"open attempt")
        require(not (root/"tmp/PAUSE").exists(),"paused")
        path=root/"tmp"/("watch25-"+run_id)
        require(not path.exists() and path.resolve()==path,"new private directory needed")
        path.mkdir(mode=0o700)
        ident=lab.preflight()
        before=sha(lab.J)
        target=Target(path)
        save(path/"start.json",dict(version="2.5-kind",phase="instrument",protocol=sha(root/"protocol.yaml"),
                                    journal=before,program=sha(Path(__file__)),watch=sha(root/"src/watch25.py"),
                                    live=sha(root/"src/p2_live.py"),image=target.image))
        try:
            target.begin()
            with lab.proxy() as px:
                agent=live.agent_on_target()
                for mode in ("fin","persistance","rupture"):
                    require(px.poll() is None,"proxy unavailable")
                    target.check()
                    watch_cycle(target,mode)
                target.logs()
                require(live.agent_on_target()==agent,"agent drift")
                save(path/"agent.json",agent)
        finally:
            if target.uid:
                target.cleanup()
        lab.verify_inputs()
        require(sha(lab.J)==before and lab.preflight()==ident,"journal or lab changed")
        save(path/"end.json",dict(journal=sha(lab.J),preflight=True,agent_unchanged=True,stop_ns=now()))
        save(path/"files.json",{f.relative_to(path).as_posix():sha(f)
                                for f in sorted(path.rglob("*")) if f.is_file()})
        watch25.durable_directory(path)
        print("Diagnostic closed, dedicated namespace removed, journal unchanged.",flush=True)


if __name__=="__main__":
    if len(sys.argv)!=3:
        sys.exit("Usage: instrument25.py ABSOLUTE_CONTINUATION RUN_ID")
    try:
        main(Path(sys.argv[1]),sys.argv[2])
    except Exception as exc:
        # Never reproduce a raw API response or command line on the console.
        reason=str(exc) if type(exc) in (ValueError,TimeoutError) and re.fullmatch(r"[a-zA-Z0-9 _-]{1,80}",str(exc)) else ""
        sys.exit("Diagnostic stopped: "+type(exc).__name__+" "+reason)

