"""AKS P3. Two fixed historical blocks. Assembly and operation in Azure only."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote
import base64, calendar, gzip, hashlib, http.client, json, os, re, signal, ssl
import subprocess, sys, threading, time
sys.path.insert(0,"/p5")
import run as hc
import arm, plan, dual, evaluate
from src import p5_source

need,pack,sha,now,stamp=hc.need,hc.pack,hc.digest,hc.now,hc.stamp
S=hc.S
NS="trg31-hc-a"
AT="trust.trustgap.io/v1alpha1"
SA=Path("/var/run/secrets/kubernetes.io/serviceaccount")
WAVE="trg31.io/direct88"
TARGET="trg31.io/target"
BIN=Path("/trg-p3")
PREFIX="d88p3"
PATH={k:("/api/v1/" if k in ("configmaps","pods") else "/apis/"+v+"/")
        +"namespaces/"+NS+"/"+k for k,v in (
            ("artifacttrustassessments",AT),("pods",""),("configmaps",""),
            ("replicasets","apps/v1"),("deployments","apps/v1"),
            ("networkpolicies","networking.k8s.io/v1"))}
ATA="artifacttrustassessments"
ORDER="40-1 80-2 10-1 20-2 10-2 10-8 80-8 40-4 40-2 10-4 20-1 40-8 80-4 20-8 80-1 20-4 80-1 10-2 20-4 80-2 20-1 10-1 20-8 10-4 20-2 80-8 40-8 40-4 80-4 40-2 40-1 10-8".split()

def freeze():
    rows=[r for r in plan.queue() if r["serie"]=="p3" and r["stimulus"]["block"]<=2]
    need(len(rows)==32,"block_length")
    for n,r in enumerate(rows):
        t=r["stimulus"]
        ident=f'p3-{1+n//16:02d}-{ORDER[n]}'
        need(r["series_position"]==n+1 and r["id"]==ident and r["version_source"]=="1.0"
             and ORDER[n]==f"{t['size']}-{t['workers']}","primary_order")
    raw=Path("/p5/artifacts.json").read_bytes()
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==
         "d5d7e16746bd6ec73d387776f35351ca16846427","inventory_git_blob")
    images=list(json.loads(raw).values())
    need(len(images)==80 and len({d for p in images for d in p})==160
         and all(len(p)==2 and all(re.fullmatch("sha256:[a-f0-9]{64}",d) for d in p) for p in images),"images")
    op=hc.file_sha(BIN)
    need(Path("/p5/p3.sha256").read_text().strip()==op and sys.version_info[:3]==(3,12,16),"runtime")
    pins={x:hc.file_sha(Path("/p5")/x) for x in ("wave.py","evaluate.py","plan.py","run.py","arm.py",
        "primary.jsonl","artifacts.json","dual.py","src/p5_source.py","work/scripts/phase10/evidence_source.py")}
    return rows,images,dict(operator=op,modules=pins)

class API:
    """Direct requests in a fixed namespace. Never log tokens or error bodies."""
    def __init__(self):
        need((SA/"namespace").read_text().strip()=="trg-q1","collector_scope")
        self.ctx=ssl.create_default_context(cafile=str(SA/"ca.crt"))
        self.local=threading.local()
    def req(self,resource,obj="",method="GET",body=None,selector=""):
        need(resource in PATH and (not obj or re.fullmatch("[a-z0-9-]+",obj)),"scope")
        conn=getattr(self.local,"conn",None)
        if conn is None:
            conn=http.client.HTTPSConnection("kubernetes.default.svc",443,context=self.ctx,timeout=6)
            self.local.conn=conn
        path=PATH[resource]+("/"+obj if obj else "")+("?labelSelector="+quote(selector,safe="") if selector else "")
        head={"Authorization":"Bearer "+(SA/"token").read_text().strip(),"Accept":"application/json",
              "Content-Type":"application/merge-patch+json" if method=="PATCH" else "application/json"}
        conn.request(method,path,pack(body) if body is not None else None,head)
        reply=conn.getresponse()
        data=reply.read(6*2**20+1)
        need(len(data)<=6*2**20,"body_limit")
        need(reply.status in {"GET":(200,),"PATCH":(200,),"POST":(201,),"DELETE":(200,202)}[method],
             "api_"+resource+"_"+method+"_"+str(reply.status))
        out=json.loads(data)
        if selector:
            need(not out["metadata"].get("continue") and out["metadata"].get("resourceVersion"),"partial_list")
            need(all(x["metadata"]["namespace"]==NS for x in out["items"]),"ns")
        return out

def request(port,path,verb="GET",limit=2**20):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=12)
    try:
        c.request(verb,path,body=b"{}" if verb=="POST" else None)
        r=c.getresponse()
        body=r.read(limit+1)
        need(r.status==200 and len(body)<=limit,"loopback_response")
        return body
    finally:
        c.close()

def manifest(t,node,label):
    name=t["workload"]
    labels={TARGET:name,WAVE:label}
    md=dict(namespace=NS,name=name,labels=labels)
    app=dict(name="app",image=t["image"],imagePullPolicy="IfNotPresent",command=["sleep","3600"],
        resources=dict(requests=dict(cpu="5m",memory="4Mi"),limits=dict(cpu="100m",memory="32Mi")),
        securityContext=dict(allowPrivilegeEscalation=False,capabilities=dict(drop=["ALL"]),readOnlyRootFilesystem=True))
    spec=dict(serviceAccountName="workload",automountServiceAccountToken=False,
        securityContext=dict(runAsNonRoot=True,runAsUser=65534,seccompProfile=dict(type="RuntimeDefault")),
        terminationGracePeriodSeconds=0,containers=[app],nodeSelector={"kubernetes.io/hostname":node})
    deployment=dict(apiVersion="apps/v1",kind="Deployment",metadata=md,spec=dict(replicas=0,
        selector=dict(matchLabels=labels),template=dict(metadata=dict(labels=labels),spec=spec)))
    assessment=dict(apiVersion=AT,kind="ArtifactTrustAssessment",metadata=md,spec=dict(
        workload=dict(kind="Deployment",name=name,namespace=NS),artifactRef=t["image"],criticality="Medium",
        schedulingStrategy="PeriodicUniform",stalenessBudget="3s",sources=[dict(type="ControlledEvidence",
        degradedCeiling="15s",untrustedCeiling="1m0s")],
        enforcementPolicy=dict(onRevoked="evict",onDegraded="quarantine",onUntrusted="quarantine")))
    return deployment,assessment

class Wave:
    def __init__(self,root,rank,doc,clock):
        self.root=root
        self.rank=rank
        self.label=f"p3-{rank:02d}"
        self.clock=clock
        self.proc=None
        self.doc=doc
        self.api=API()
        self.lock=threading.Lock()
        self.tag=WAVE+"="+self.label
        self.names={t["workload"]:t for t in doc["fleet"]["targets"]}
        self.owned={}
        self.channels={}
        self.controllers={}
        self.bad=[]
        self.rows=[]
        self.log=(root/"samples.jsonl").open("xb")
        self.ctx_stop=threading.Event()
        self.public=None

    def guard(self):
        self.clock.gate()
        if self.proc is not None:need(self.proc.poll() is None,"operator_exit")
        need(not self.bad and not self.srv.journal.failed.is_set(),"trace_failure")

    def event(self,kind,left,data):
        end=stamp()
        with self.lock:
            row=dict(seq=len(self.rows)+1,kind=kind,start=left,end=end,data=data)
            self.log.write(pack(row)+b"\n")
            self.log.flush()
            self.rows.append(row)
        return row

    def create(self,resource,item):
        self.guard()
        left=stamp()
        name=item["metadata"]["name"]
        x=self.api.req(resource,method="POST",body=item)
        m=x["metadata"]
        need(m["name"]==name and m["uid"] and m["namespace"]==NS and m["labels"][WAVE]==self.label
             and not m.get("ownerReferences") and not m.get("deletionTimestamp"),"created_scope")
        self.owned[resource,name]=m["uid"]
        self.event("created",left,[resource,name,m["uid"],m["resourceVersion"]])
        if resource==ATA:need(x["spec"]==item["spec"] and not x.get("status"),"new_assessment")
        if resource=="deployments":need(x["spec"]["replicas"]==0,"bootstrap_zero")
        if resource=="configmaps":need(x["immutable"] and x["data"]==item["data"],"evidence_config")

    def setup(self):
        self.public=self.srv.RequestHandlerClass.store.public_key_b64
        self.create("configmaps",dict(apiVersion="v1",kind="ConfigMap",immutable=True,
            metadata=dict(namespace=NS,name="trustgap-controlled-evidence-"+self.label,labels={WAVE:self.label}),
            data=dict(baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=self.public)))
        def setup_one(name):
            dep,ata=manifest(self.names[name],self.doc["placements"][name],self.label)
            self.create("deployments",dep)
            self.create(ATA,ata)
        with ThreadPoolExecutor(max_workers=5) as pool:list(pool.map(setup_one,self.names))

    def observe(self,resource):
        self.guard()
        left=stamp()
        data=self.api.req(resource,selector=self.tag)
        result={}
        for obj in data["items"]:
            m,s=obj["metadata"],obj["spec"]
            n=m["labels"][TARGET]
            need(n in self.names and m["uid"] and m["labels"][WAVE]==self.label,"foreign")
            ref=self.names[n]["image"]
            out=dict(uid=m["uid"],rv=m["resourceVersion"])
            if resource in ("deployments",ATA):
                need(n not in result and self.owned[resource,n]==m["uid"] and m["name"]==n
                     and not m.get("deletionTimestamp"),"changed")
            if resource==ATA:
                need(s==manifest(self.names[n],self.doc["placements"][n],self.label)[1]["spec"]
                     and m["generation"]==1,"ata_changed")
                st=obj.get("status") or {}
                src=st.get("sourceStates") or []
                cond=[x for x in (st.get("conditions") or []) if x["type"]=="TRG31Applied"]
                out.update(state=st.get("trustState"),action=st.get("currentEnforcementAction"),
                    observed=st.get("observedGeneration"),source=src,condition=cond)
            elif resource=="deployments":
                pod=s["template"]["spec"]
                need(s["selector"]["matchLabels"]=={WAVE:self.label,TARGET:n} and
                     pod["containers"][0]["image"]==ref and s["replicas"] in (0,1),"deployment_scope")
                out.update(scale=s["replicas"],marker=m.get("annotations",{}).get("trustgap.io/evict-scaled-to-zero"))
            elif resource in ("pods","replicasets"):
                owners=m["ownerReferences"]
                need(len(owners)==1 and owners[0].get("controller") is True,"owner")
                owner=owners[0]
                out.update(owner=owner["uid"],name=m["name"],deleting=bool(m.get("deletionTimestamp")))
                if resource=="replicasets":
                    need(n not in result and owner["uid"]==self.owned["deployments",n] and
                         owner["name"]==n and owner["kind"]=="Deployment" and
                         s["template"]["spec"]["containers"][0]["image"]==ref,"rs_chain")
                    need(self.controllers.setdefault(n,m["uid"])==m["uid"],"rs_changed")
                else:
                    need(self.controllers[n]==owner["uid"] and owner["kind"]=="ReplicaSet" and
                         s["serviceAccountName"]=="workload" and s["automountServiceAccountToken"] is False
                         and len(s["containers"])==1 and s["containers"][0]["name"]=="app" and
                         s["containers"][0]["image"]==ref and s["terminationGracePeriodSeconds"]==0,"pod_chain")
                    states=obj.get("status",{}).get("containerStatuses",[])
                    c=states[0] if states else {}
                    out.update(node=s.get("nodeName"),imageID=c.get("imageID"),container=c.get("containerID"),
                        restarts=c.get("restartCount"),ready=c.get("ready") and bool(c.get("state",{}).get("running")))
                    result.setdefault(n,[]).append(out)
                    continue
            result[n]=out
        if resource in (ATA,"deployments"):need(result.keys()==self.names.keys(),"missing")
        return self.event(resource,left,dict(rv=data["metadata"]["resourceVersion"],items=result))

    def channel(self,n):
        out={}
        for prefix in ("trg31-anchor-","trg31-decision-"):
            name=prefix+n
            obj=self.api.req("configmaps",name)
            md=obj["metadata"]
            labels={TARGET:n,"trg31.io/assessment":self.owned[ATA,n],
                    "trg31.io/workload":self.owned["deployments",n],"trg31.io/manager":"controller31"}
            need(md["name"]==name and md["namespace"]==NS and md["labels"]==labels and md["uid"] and
                 not md.get("ownerReferences") and not md.get("deletionTimestamp"),"channel_scope")
            need(self.channels.setdefault(name,md["uid"])==md["uid"],"channel_changed")
            if prefix=="trg31-decision-":
                x=obj["data"]
                need(x["assessmentUID"]==self.owned[ATA,n] and x["workloadUID"]==self.owned["deployments",n]
                     and x["image"]==self.names[n]["image"] and x["backend"]=="B","decision_scope")
            out[name]=dict(uid=md["uid"],rv=md["resourceVersion"],data=obj["data"],at=stamp())
        return out

    def snapshot(self):
        left=stamp()
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=dict(zip(self.names,pool.map(self.channel,self.names)))
        return self.event("channels",left,result)

    def scale_up(self,n):
        self.guard()
        left=stamp()
        old=self.api.req("deployments",n)
        need(old["metadata"]["uid"]==self.owned["deployments",n] and
             not old["metadata"].get("deletionTimestamp") and old["spec"]["replicas"]==0 and
             not old["metadata"].get("annotations",{}).get("trustgap.io/evict-scaled-to-zero"),"bootstrap_scale")
        patch={"metadata":{"resourceVersion":old["metadata"]["resourceVersion"]},"spec":{"replicas":1}}
        d=self.api.req("deployments",n,"PATCH",patch)
        need(d["metadata"]["uid"]==self.owned["deployments",n] and d["spec"]["replicas"]==1,"scale_up")
        self.event("bootstrap",left,[n,d["metadata"]["uid"],d["metadata"]["resourceVersion"]])

    def renew(self):
        # Refresh only already-issued pre-stimulus records. Join before any POST.
        try:
            store=self.srv.RequestHandlerClass.store
            while not self.ctx_stop.wait(4):
                for t in self.names.values():
                    if self.ctx_stop.is_set():return
                    ref=t["image"]
                    with store.lock:
                        if ref in store.latest:
                            need(store.latest[ref]["statement"]["status"]=="trusted","renew_after")
                            store.issue(ref,"trusted","TRG31 pre-wave renewal")
        except Exception:
            self.bad.append("renewal")

    def initial_state(self):
        end=now()+120*S
        while True:
            x=self.observe(ATA)["data"]["items"]
            if all(evaluate.state(item,"TRUSTED") for item in x.values()):break
            need(now()<end,"bootstrap_status")
            time.sleep(.5)
        need(self.observe("replicasets")["data"]["items"].keys()==self.names.keys(),"bootstrap_rs")
        with ThreadPoolExecutor(max_workers=6) as pool:list(pool.map(self.scale_up,self.names))
        baseline=None
        end=now()+100*S
        while True:
            need(now()<end,"readiness")
            p=self.observe("pods")
            a=self.observe(ATA)
            if evaluate.ready(p["data"]["items"],self.doc) and all(
                    evaluate.state(i,"TRUSTED") for i in a["data"]["items"].values()):
                if baseline is None:baseline=p["end"][2]
                if p["start"][0]-baseline>=S:break
            else:
                baseline=None
            time.sleep(.25)
        self.snapshot()
        self.ctx_stop.set()
        self.renewal.join(10)
        need(not self.renewal.is_alive(),"renewal_active")
        with self.srv.journal.lock:
            entries=list(self.srv.journal.records)
        verified=set()
        for x in entries:
            need(x["route"]=="get" and x["status"]=="OK" and
                 x["record"]["signing_key_b64"]==self.public and
                 p5_source.source.verify_statement(x["record"]) and
                 x["record"]["statement"]["subject"]==x["subject"] and
                 x["record"]["statement"]["status"]=="trusted","trusted_evidence")
            verified.add(x["subject"])
        need(verified=={t["image"] for t in self.names.values()},"missing_evidence")

    def metrics(self):
        left=stamp()
        text=request(18771,"/metrics",limit=4*2**20).decode()
        values=[line for line in text.splitlines() if line.startswith((
           "process_cpu_seconds_total ","process_resident_memory_bytes ","process_start_time_seconds ",
           "trg31_multi_","rest_client_request_duration_seconds_sum","rest_client_request_duration_seconds_count",
           "rest_client_rate_limiter_duration_seconds_sum","rest_client_rate_limiter_duration_seconds_count"))]
        need(any(line.startswith("process_cpu_seconds_total ") for line in values),"missing_metrics")
        self.event("metrics",left,values)

    def measure(self):
        barrier=threading.Barrier(len(self.names)+1,timeout=12)
        def revoke(n):
            target=self.names[n]["image"]
            barrier.wait()
            start=stamp()
            signed=json.loads(request(18773,"/admin/revoke/"+quote(target,safe=""),"POST"))
            return self.event("revoke",start,dict(name=n,signed=signed))
        with ThreadPoolExecutor(max_workers=len(self.names)) as pool:
            jobs=[pool.submit(revoke,n) for n in self.names]
            try:
                self.metrics()
                need(evaluate.ready(self.observe("pods")["data"]["items"],self.doc),"baseline_pods")
                need(all(x["scale"]==1 and not x["marker"] for x in self.observe("deployments")["data"]["items"].values()),"baseline_scale")
                need(all(evaluate.state(x,"TRUSTED") for x in self.observe(ATA)["data"]["items"].values()),"baseline_assessment")
                self.event("barrier",stamp(),len(jobs))
                barrier.wait()
            except BaseException:
                barrier.abort()
                raise
            end=None
            next_owner=next_metrics=0
            while True:
                due=now()
                if end is None and all(j.done() for j in jobs):
                    end=max(j.result()["end"][2] for j in jobs)+60*S
                self.observe("pods")
                self.observe(ATA)
                if due>=next_owner:
                    self.observe("deployments")
                    next_owner=due+S//2
                if due>=next_metrics:
                    self.metrics()
                    next_metrics=due+S
                if end and due>=end+4*S:break
                time.sleep(max(0,(due+S//4-now())/S))
        self.observe("deployments")
        self.metrics()
        self.snapshot()

    def acquire(self,out):
        self.guard()
        path=self.root/"multi.json"
        hc.keep(path,pack(self.doc["fleet"]))
        env={k:os.environ[k] for k in ("PATH","KUBERNETES_SERVICE_HOST","KUBERNETES_SERVICE_PORT")}
        env.update(TRG_NAMESPACE=NS,TRG31_NAMESPACE=NS,TRG31_BACKEND="B",TRG31_CILIUM="0",TRG31_PLAN=str(path))
        for t in ("STATUS","TRANSPORT","COLLECTOR"):env["TRG_"+t]=str(self.root/(t.lower()+".jsonl"))
        workers=self.doc["lineage"]["stimulus"]["workers"]
        flags=[f"--max-concurrent-reconciles={workers}",*[x for x in hc.FLAGS if "max-concurrent" not in x]]
        self.proc=subprocess.Popen([str(BIN),*flags],cwd=self.root,env=env,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,close_fds=True)
        def capture():
            try:
                with self.proc.stdout as pipe,(self.root/"operator.jsonl").open("xb") as f:
                    for raw in pipe:
                        if not raw.startswith(b"{"):continue
                        x=json.loads(raw)
                        if str(x.get("event","")).startswith(("trg31_multi_","trg31_decision")):
                            f.write(pack(x)+b"\n")
            except Exception:
                self.bad.append("operator_capture")
        trace=threading.Thread(target=capture,daemon=True)
        self.renewal=threading.Thread(target=self.renew,daemon=True)
        try:
            trace.start()
            self.renewal.start()
            hc.ready(self)
            with (self.root/"identity.jsonl").open("xb") as f:
                identity=hc.identity_event(f,self.label,"start",self.proc,self.doc["pins"]["operator"])
                self.initial_state()
                out["measurement_started"]=True
                self.measure()
                self.guard()
                need(hc.identity_event(f,self.label,"end",self.proc,self.doc["pins"]["operator"])==identity,
                     "operator_restart")
        finally:
            self.ctx_stop.set()
            hc.halt(self.proc,out)
            if trace.ident is not None:trace.join(8)
            if self.renewal.ident is not None:self.renewal.join(8)
        need(not trace.is_alive() and not self.bad and out["operator_exit"]==0 and not out.get("unexpected_exit"),
             "operator_stop")

    def run(self,out):
        p5_source.ROOT=self.root
        (self.root/"raw"/self.label).mkdir(parents=True)
        p5_source.RecordedServer.request_queue_size=256
        with p5_source.make_server("raw","trg31-d88p3",self.label,port=18773,target="aks",embedded=True) as srv:
            self.srv=srv
            thread=threading.Thread(target=srv.serve_forever,kwargs=dict(poll_interval=.03))
            thread.start()
            try:
                self.setup()
                self.acquire(out)
            finally:
                srv.shutdown()
                thread.join(10)
                need(not thread.is_alive(),"source_stop")
        need(not self.srv.journal.failed.is_set(),"source_failure")
        self.clock.cover()

    def cleanup(self):
        # Called only after both read-backs of the sealed raw evidence and result.
        # No discovery by name pattern and no deletion of any Pod/RS by this client.
        deleted=[]
        def remove(pair):
            hc.permitted(25)
            resource,n=pair
            obj=self.api.req(resource,n)
            meta=obj["metadata"]
            identity=self.owned.get(pair) or self.channels[n]
            need(meta["uid"]==identity and not meta.get("ownerReferences") and
                 not meta.get("deletionTimestamp") and meta["name"]==n and meta["namespace"]==NS,"delete_uid")
            if pair in self.owned:
                need(meta["labels"][WAVE]==self.label,"delete_label")
            else:
                target=meta["labels"][TARGET]
                need(meta["labels"]["trg31.io/workload"]==self.owned["deployments",target]
                     and meta["labels"]["trg31.io/assessment"]==self.owned[ATA,target],"delete_owner")
            pre=dict(uid=identity,resourceVersion=meta["resourceVersion"])
            self.api.req(resource,n,"DELETE",dict(apiVersion="v1",kind="DeleteOptions",
                                                preconditions=pre,propagationPolicy="Foreground"))
            return dict(resource=resource,name=n,**pre)
        for group in ([(r,n) for r,n in self.owned if r=="deployments"],
                      [(r,n) for r,n in self.owned if r==ATA],
                      [("configmaps",n) for n in self.channels]+[(r,n) for r,n in self.owned if r=="configmaps"]):
            with ThreadPoolExecutor(max_workers=5) as pool:
                deleted.extend(pool.map(remove,group))
        stop=now()+70*S
        while True:
            hc.permitted(20)
            if all(not self.api.req(k,selector=self.tag)["items"] for k in ("deployments","replicasets","pods",ATA)):
                break
            need(now()<stop,"cleanup_deadline")
            time.sleep(1)
        return deleted

def path(rank,attempt):
    return f"{PREFIX}/r{rank:02d}"+(f"/a{attempt:02d}" if attempt>1 else "")

def record(name,body):
    need(re.fullmatch(r"(?:opening|result|cleanup|plan)\.json|archive\.\d{3}\.gz",name),"blob_name")
    hc.keep(hc.ROOT/name,body)
    ref=f"{path(current,attempt)}/{name}"
    pin=dual.put(ref,body)
    need(pin==sha(body),"blob_sha")
    hc.last_progress=now()
    return pin

def paired(rank,trial,pin,rows,retry):
    need(re.fullmatch("[a-f0-9]{64}",pin),"prior_hash")
    tenant,stores=dual._config()
    def read(name):
        p=f"{path(rank,trial)}/{name}.json"
        a,b=[dual._transfer(tenant,x,p)[1] for x in stores]
        need(a==b and a,"prior_copies")
        return a
    data=read("result")
    r=json.loads(data)
    clean=json.loads(read("cleanup"))
    need(sha(data)==pin==clean["result_sha256"] and clean["complete"] is True and
         r["rank"]==rank and r["id"]==rows[rank-1]["id"] and r["attempt"]==trial and
         r["parts"] and r["archive_sha256"],"prior")
    if retry:
        need(r["complete"] is False and r["outcome"]=="invalid" and r["error"] and
             not r["measurement_started"],"retry_excluded")
    else:
        need(r["complete"] is True and r["outcome"] in ("ok","censored"),"prior_incomplete")

def archive(root,label,out):
    payload={}
    files=["samples.jsonl","identity.jsonl","multi.json","operator.jsonl","clock.json",
           "status.jsonl","transport.jsonl","collector.jsonl","plan.json"]
    files+=[f"raw/{label}/source/"+k for k in ("access.jsonl","evidence_log.jsonl","public.raw")]
    for rel in files:
        p=root/rel
        if not p.exists():continue
        need(p.resolve()==p and p.stat().st_nlink==1 and p.is_file(),"archive_path")
        payload[rel]=base64.b64encode(p.read_bytes()).decode()
    data=gzip.compress(pack(payload),compresslevel=4,mtime=0)
    out.update(archive_sha256=sha(data),parts=[])
    for i,offset in enumerate(range(0,len(data),dual.LIMIT)):
        name=f"archive.{i:03d}.gz"
        part=data[offset:offset+dual.LIMIT]
        out["parts"].append(dict(name=name,bytes=len(part),sha256=record(name,part)))

def one(root,rank,prior,rows,images,pins,nodes,registry):
    hc.permitted(440)
    if rank>1:paired(rank-1,prior_attempt,prior,rows,False)
    else:need(not prior,"unexpected_link")
    if attempt>1:paired(rank,attempt-1,incident,rows,True)
    row=rows[rank-1]
    t=row["stimulus"]
    size=t["size"]
    label=f"p3-{rank:02d}"
    targets=[]
    placements={}
    for i,(dg,_) in enumerate(images[:size]):
        name=f"{label}-{i:02d}"
        placements[name]=nodes[(i+t["block"]-1)%2]
        targets.append(dict(namespace=NS,assessment=name,workload=name,image=registry+"/trg/p5@"+dg,
                            criticality="Medium",degradedSeconds=15,untrustedSeconds=60))
    fleet=dict(version=1,mode="native",action="evict",strategy="PeriodicUniform",tauSeconds=3,
               budgetPerMinute=0,kubeQPS=40,kubeBurst=60,targets=targets)
    hc.ROOT=root/f"r{rank:02d}"
    hc.ROOT.mkdir(mode=0o700)
    hc.capacity()
    left=stamp()
    op=dict(schema="trg.aks.d88p3.opening/1",attempt=attempt,incident=incident,rank=rank,id=row["id"],previous_sha256=prior,
            revision=os.environ["REVISION"],identity=hc.host(),until=os.environ["P3_UNTIL"],started=left,pins=pins)
    opening=record("opening.json",pack(op))
    print("P3_OPEN",rank,row["id"],opening,flush=True)
    doc=dict(rank=rank,lineage=row,placements=placements,fleet=fleet,images=images[:size],
             pins=pins,opening_sha256=opening,horizons=[5,10,30,60],gap_ns=750000000,
             variant="aks-native-mono-namespace-api-grace0",source_renewal_seconds=4,
             node_kubelet_stats="not_authorized",poll_ms=250)
    out=dict(schema="trg.aks.d88p3.result/1",attempt=attempt,incident=incident,rank=rank,id=row["id"],size=size,workers=t["workers"],
             opening_sha256=opening,previous_sha256=prior,measurement_started=False,
             complete=False,outcome="invalid",started=left)
    clock=hc.Clock()
    w=None
    try:
        out["plan_sha256"]=record("plan.json",pack(doc))
        clock.thread.start()
        clock.cover(481)
        w=Wave(hc.ROOT,rank,doc,clock)
        w.run(out)
        clock.gate()
    except Exception as exc:
        out.update(error=hc.reason(exc),complete=False,outcome="invalid")
    finally:
        if w is not None:w.log.close()
        clock.done.set()
        if clock.thread.ident is not None:clock.thread.join(4)
        proof=clock.proof()
        if clock.thread.is_alive() or proof["error"] or len(clock.rows)<481 or hc.cancelled:
            out.update(complete=False,outcome="invalid",error=out.get("error","clock_invalid"))
        hc.keep(hc.ROOT/"clock.json",pack(proof))
        out.update(clock_count=proof["count"],span_ns=proof["span_ns"],ended=stamp())
    if "error" not in out:
        try:
            result=evaluate.replay(hc.ROOT)
            out.update(analysis=result,outcome=result["outcome"],complete=True)
        except Exception as exc:
            out.update(error=hc.reason(exc),complete=False,outcome="invalid")
    archive(hc.ROOT,label,out)
    result_pin=record("result.json",pack(out))
    print("P3_RESULT",rank,out["outcome"],result_pin,out.get("error","none"),flush=True)
    clean=dict(rank=rank,result_sha256=result_pin,complete=False)
    try:
        if w is not None and (w.proc is None or w.proc.poll() is not None):
            clean["deleted"]=w.cleanup()
            clean["complete"]=True
    except Exception as exc:
        clean["error"]=hc.reason(exc)
    digest=record("cleanup.json",pack(clean))
    print("P3_CLEANUP",rank,clean["complete"],digest,flush=True)
    need(out["complete"] and clean["complete"],"stop_series")
    return result_pin

def main():
    rows,images,pins=freeze()
    if sys.argv[1:]==["--check"]:
        print("P3_PROFILE",rows[0]["id"],len(rows),len(images),pack(pins).decode())
        return
    need(len(sys.argv)==1 and (SA/"namespace").read_text().strip()=="trg-q1","collector")
    first,last=[int(os.environ[k]) for k in ("P3_FIRST","P3_LAST")]
    need(1<=first<=last<=min(first+2,32) and (first!=1 or last==1),"range")
    registry=os.environ["REGISTRY"]
    nodes=os.environ["P3_NODES"].split(",")
    need(len(set(nodes))==len(nodes)==2 and all(re.fullmatch("[a-z0-9-]{1,63}",n) for n in nodes)
         and re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io",registry)
         and re.fullmatch("[a-f0-9]{40}",os.environ["REVISION"]),"bindings")
    hc.wall_stop=calendar.timegm(time.strptime(os.environ["P3_UNTIL"],"%Y-%m-%dT%H:%M:%SZ"))*S
    hc.last_progress=now()
    hc.mono_stop=now()+min(1860*S,hc.wall_stop-time.time_ns())
    root=Path("/evidence/d88p3")
    need(root.parent.resolve()==root.parent and root.parent.stat().st_dev!=Path("/").stat().st_dev,"mount")
    root.mkdir(mode=0o700)
    pin=os.environ.get("P3_PREVIOUS","")
    global current,attempt,prior_attempt,incident
    prior_attempt=int(os.environ.get("P3_PRIOR_ATTEMPT","1"))
    attempt=int(os.environ.get("P3_ATTEMPT","1"))
    incident=os.environ.get("P3_INCIDENT","")
    need(1<=prior_attempt<=3 and 1<=attempt<=3 and
         ((attempt==1 and not incident) or (attempt>1 and first==last and incident)),"attempt")
    for n in range(first,last+1):
        current=n
        pin=one(root,n,pin,rows,images,pins,nodes,registry)
        prior_attempt=attempt

if __name__=="__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,hc.stop_requested)
    try:
        main()
    except Exception as e:
        print("P3_REFUSED",hc.reason(e),flush=True)
        if sys.argv[1:]==["--check"]:raise
        sys.exit(2)
