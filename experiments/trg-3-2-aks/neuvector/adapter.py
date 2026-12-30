"""Controller-side bridge only. No cluster provisioning, discovery scan or CLI.
The trusted coordinator supplies live observation callbacks, an exclusive lease
and a durable recorder. Never pass the bearer or raw responses to the recorder.
"""
import base64
import calendar
import datetime
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
from plan import TARGET_NS, S, EPS, decode, pack, sha, require, positions

HEX = re.compile("[0-9a-f]{64}")
IMAGE = re.compile(r"[a-z0-9][a-z0-9._:/-]+@sha256:[a-f0-9]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]")
CONFIG = ("ClusterUID","NamespaceUID","Namespace","Workload","Image","Backend",
          "JournalNamespace","JournalName","JournalUID","PublicKeyB64","SourceKeyB64")
BINDING = ("Backend","AssessmentUID","WorkloadUID","Image","SpecHash")
FIELDS = ("Binding","Generation","Version","Issued","Decided","Expires","Digest","KeyPin","State","Action")
ACTIONS = ("withdraw", "replacement", "restore")


def nanos(value):
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z",value)
    require(m, "bad_utc")
    date = datetime.datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(date.timetuple())*S + int((m[2] or "").ljust(9,"0"))


def b64(value):
    data = base64.b64decode(value,validate=True)
    require(base64.b64encode(data).decode()==value,"b64")
    return data


def wire(value):
    # Go encoding/json on schema-restricted ASCII fields, in Go declaration order.
    return json.dumps(value,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()


def scope_hash(cfg):
    return sha(b"TRG32/scope/v1\n"+wire({k:cfg[k] for k in CONFIG}))


def verify_record(cfg, proof, action, when, *, renewal=False):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    require(action in ACTIONS and set(cfg)==set(CONFIG) and cfg["Namespace"]==TARGET_NS and
            cfg["Backend"] in ("B","C") and IMAGE.fullmatch(cfg["Image"]),"scope")
    require(all(NAME.fullmatch(cfg[k]) and ".." not in cfg[k] for k in CONFIG
                if k not in ("Image","Backend","PublicKeyB64","SourceKeyB64")),"scope_names")
    require(cfg["JournalNamespace"]!=TARGET_NS and len({cfg[k] for k in ("ClusterUID","NamespaceUID","JournalUID")})==3 and
            cfg["SourceKeyB64"]!=cfg["PublicKeyB64"],"separation")
    require(proof["journal_uid"]==cfg["JournalUID"] and proof["journal_rv"] and proof["anchor_rv"]
            and proof["anchor"]==proof["record"],"fence")
    scope = scope_hash(cfg)
    raw = proof["record"].encode("ascii")
    require(0<len(raw)<=8192,"size")
    key = Ed25519PublicKey.from_public_bytes(b64(cfg["PublicKeyB64"]))
    key.verify(b64(proof["signature"]), b"TRG32/decision/v1\n"+scope.encode()+b"\n"+raw)
    rec=decode(raw)
    bind=rec["Binding"]
    require(tuple(rec)==FIELDS and tuple(bind)==BINDING and wire(rec)==raw and
            bind["Image"]==cfg["Image"] and bind["Backend"]==cfg["Backend"] and
            bind["WorkloadUID"]!=bind["AssessmentUID"] and NAME.fullmatch(bind["WorkloadUID"]) and
            NAME.fullmatch(bind["AssessmentUID"]) and HEX.fullmatch(bind["SpecHash"]),"binding")
    require(type(rec["Generation"]) is int and 0<rec["Generation"]<2**64-1 and
            type(rec["Version"]) is int and 0<rec["Version"]<2**63,"generation")
    issued,decided,expires=map(nanos,(rec["Issued"],rec["Decided"],rec["Expires"]))
    require(issued<=decided<=when and 0<expires-decided<=12*S and
            rec["KeyPin"]==sha(wire(cfg["SourceKeyB64"])),"dates")
    state,mode=("TRUSTED","") if action=="restore" else ("REVOKED","quarantine")
    require((rec["State"],rec["Action"])==(state,mode),"state")
    if mode=="":
        require(expires-issued<=12*S and expires>when+EPS,"expired_restore")
    # REVOKED remains the signed high-water mark, never a new allowance.
    body=b64(proof["payload_b64"])
    source=Ed25519PublicKey.from_public_bytes(b64(cfg["SourceKeyB64"]))
    source.verify(b64(proof["source_signature"]),body)
    obj=decode(body)
    require(not renewal or action=="restore","renewal_intent")
    intent = ("renew" if renewal else "grant") if action=="restore" else "revoke"
    expected = ":".join(("TRG32/v1",scope,bind["AssessmentUID"],bind["WorkloadUID"],intent))
    require(obj["reason"]==expected and sha(body)==rec["Digest"] and obj["subject"]==cfg["Image"] and
            obj["status"]==state.lower() and type(obj["version"]) is int and
            obj["version"]==rec["Version"] and nanos(obj["issued_at"])==issued,"source")
    return rec


class Transport:
    """One TLS connection per operation. The mounted value includes the API key name."""
    def __init__(self, service, ca_file, key_file):
        require(service in ("neuvector-svc-controller-api.neuvector.svc",
                            "neuvector-svc-controller-api.neuvector.svc.cluster.local"),"service")
        self.service=service
        self.ctx=ssl.create_default_context(cafile=str(ca_file))
        self.ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        self.key_file=Path(key_file)

    def call(self, endpoint, command):
        require(HEX.fullmatch(endpoint) and command in ("read","config","withdraw","restore"),"api_scope")
        op="GET" if command in ("read","config") else "PATCH"
        uri="/v1/workload/"+endpoint+("/config" if command=="config" else "")
        body=pack({"config":{"quarantine":command=="withdraw"}}) if op=="PATCH" else None
        client=http.client.HTTPSConnection(self.service,10443,timeout=2,context=self.ctx)
        try:
            value=self.key_file.read_text(encoding="ascii").strip()
            require(re.fullmatch(r"[!-9;-~]{1,253}:[!-9;-~]{12,4096}",value),"credential")
            client.request(op,uri,body,{"X-Auth-Apikey":value,"Content-Type":"application/json","Connection":"close"})
            response=client.getresponse()
            raw=response.read(1024**2+1)
            require(response.status==200 and len(raw)<=1024**2,"controller_response")
            return decode(raw) if raw else {}
        except Exception:
            raise ValueError("controller_unavailable") from None
        finally:
            client.close()


def stamp():
    return dict(lo=time.monotonic_ns(),utc=time.time_ns(),hi=time.monotonic_ns())


def identity(pod, cfg, uid, run, node):
    m,s,status=pod["metadata"],pod["spec"],pod["status"]
    require(m["namespace"]==TARGET_NS and m["uid"]==uid and m["resourceVersion"] and
            m["labels"]["trg32.io/trial"]==run and m["labels"]["trg32.io/role"]=="target" and
            not m.get("deletionTimestamp") and status["phase"]=="Running","pod")
    require(s["nodeName"]==node and not s.get("hostNetwork") and not s.get("hostPID") and
            s["automountServiceAccountToken"] is False and not s.get("ephemeralContainers") and
            not status.get("ephemeralContainerStatuses"),"pod_scope")
    container,=s["containers"]
    live,=status["containerStatuses"]
    require(live["name"]==container["name"] and container["image"]==cfg["Image"] and
            live["imageID"].endswith("@"+cfg["Image"].split("@")[1]) and live["ready"] is True and
            live["restartCount"]==0 and "running" in live["state"],"image")
    token=live["containerID"].removeprefix("containerd://")
    require(HEX.fullmatch(token) and live["containerID"]=="containerd://"+token,"cri")
    return token


def project(response,op):
    if op=="read":
        work=response["workload"]
        def hashed(k):
            text=work.get(k)
            return sha(text.encode()) if text else None
        return dict(endpoint=hashed("id"),node=hashed("host_name"),host=hashed("host_id"),
                    enforcer=hashed("enforcer_id"),name=hashed("pod_name"),parent=hashed("share_ns_with"),
                    scoped=work["domain"]==TARGET_NS,capable=work.get("cap_quarantine") is True,
                    state=work["state"])
    if op=="config":
        config=response["config"]
        return dict(quarantine=config["quarantine"],user=config.get("quarantine_reason")=="user-configured")
    return None


def lookup(call, app, pod, node):
    child=call(app,"read")["workload"]
    require(child["id"]==app and child["pod_name"]==pod and child["domain"]==TARGET_NS and child["host_name"]==node and
            child["host_id"] and child["state"] not in ("exit","unmanaged"),"child")
    sandbox=child["share_ns_with"]
    require(HEX.fullmatch(sandbox) and sandbox!=app,"sandbox")
    parent=call(sandbox,"read")["workload"]
    require(parent["id"]==sandbox and not parent.get("share_ns_with") and
            parent["pod_name"]==pod and parent["domain"]==TARGET_NS and
            parent["host_name"]==node and parent["host_id"]==child["host_id"] and
            parent["enforcer_id"] and parent["enforcer_id"]==child["enforcer_id"] and
            parent["cap_quarantine"] is True and parent["state"] in
            ("protect","monitor","discover","quarantined"),"unmanaged")
    config=call(sandbox,"config")["config"]
    require(type(config["quarantine"]) is bool and (not config["quarantine"] or
            config.get("quarantine_reason")=="user-configured"),"config")
    return sandbox,config["quarantine"],parent["state"],(parent["host_id"],parent["enforcer_id"])


def verify_lineage(pod,owner,cfg,decision):
    """Use Kubernetes GET objects from the trusted coordinator, never a name-only mapping."""
    bind=decision["Binding"]
    ata=owner["assessment"]
    deploy=owner["deployment"]
    rs=owner["replicaset"]
    for obj,kind,api in ((pod,"Pod","v1"),(rs,"ReplicaSet","apps/v1"),
                         (deploy,"Deployment","apps/v1"),
                         (ata,"ArtifactTrustAssessment","trust.trustgap.io/v1alpha1")):
        m=obj["metadata"]
        require(obj["kind"]==kind and obj["apiVersion"]==api and m["namespace"]==TARGET_NS and
                m["uid"] and m["resourceVersion"] and m["name"] and not m.get("deletionTimestamp"),"owner")
    for obj,parent in ((pod,rs),(rs,deploy)):
        link,=obj["metadata"]["ownerReferences"]
        require(link["controller"] is True and link["kind"]==parent["kind"] and link["apiVersion"]=="apps/v1"
                and all(link[k]==parent["metadata"][k] for k in ("uid","name")),"controller_ref")
    require(deploy["metadata"]["uid"]==bind["WorkloadUID"] and deploy["metadata"]["name"]==cfg["Workload"]
            and ata["metadata"]["uid"]==bind["AssessmentUID"] and ata["spec"]["artifactRef"]==cfg["Image"]
            and ata["spec"]["workload"]==dict(kind="Deployment",namespace=TARGET_NS,name=cfg["Workload"])
            and ata["spec"]["enforcementPolicy"]["onRevoked"]=="quarantine","artifact")
    for obj in (deploy,rs):
        selector=obj["spec"]["selector"]
        require(obj["spec"]["replicas"]==1 and not selector.get("matchExpressions")
                and selector["matchLabels"]["trg31.io/target"]==cfg["Workload"]
                and all(pod["metadata"]["labels"][k]==obj["spec"]["template"]["metadata"]["labels"][k]==v
                        for k,v in selector["matchLabels"].items()),"selection")
        c,=obj["spec"]["template"]["spec"]["containers"]
        require(c["image"]==cfg["Image"],"template")


class LiveReader:
    """Injected kubeget(path) must do an authenticated, non-cached GET.
    resolve(action,uid) checks the active lease, authorized names and source bytes.
    Reads are bounded to the objects explicitly handed over by the coordinator."""
    def __init__(self,cfg,kubeget,resolve):
        self.cfg,self.get,self.resolve=cfg,kubeget,resolve

    def __call__(self,action,uid):
        c=self.cfg
        task=self.resolve(action,uid)
        require(task["exclusive_until_ns"]>time.time_ns()+3*S and task["uid"]==uid and
                task["cluster_uid"]==c["ClusterUID"] and task["namespace_uid"]==c["NamespaceUID"],"lease")
        for value in (task["replicaset"],task["pod"],task["assessment"],c["JournalNamespace"],c["JournalName"],c["Workload"]):
            require(NAME.fullmatch(value) and ".." not in value,"resource")
        root="/api/v1/namespaces/"+TARGET_NS+"/"
        apps="/apis/apps/v1/namespaces/"+TARGET_NS+"/"
        ats="/apis/trust.trustgap.io/v1alpha1/namespaces/"+TARGET_NS+"/artifacttrustassessments/"
        journal="/api/v1/namespaces/"+c["JournalNamespace"]+"/configmaps/"+c["JournalName"]
        a=self.get(journal)
        owner=dict(assessment=self.get(ats+task["assessment"]),deployment=self.get(apps+"deployments/"+c["Workload"]),
                   replicaset=self.get(apps+"replicasets/"+task["replicaset"]))
        pod=self.get(root+"pods/"+task["pod"])
        anchor=self.get(root+"configmaps/trg31-anchor")
        b=self.get(journal)
        for obj,ns,name in ((a,c["JournalNamespace"],c["JournalName"]),(b,c["JournalNamespace"],c["JournalName"]),
                            (anchor,TARGET_NS,"trg31-anchor")):
            m=obj["metadata"]
            require(obj["kind"]=="ConfigMap" and obj["apiVersion"]=="v1" and m["name"]==name and
                    m["namespace"]==ns and m["uid"] and m["resourceVersion"] and not m.get("ownerReferences")
                    and not m.get("deletionTimestamp") and not obj.get("binaryData"),"cm")
        require(all(a["metadata"][k]==b["metadata"][k] for k in ("uid","resourceVersion")) and
                a["data"]==b["data"] and set(b["data"])=={"record","signature"} and set(anchor["data"])=={"record"}
                and not b.get("immutable") and time.time_ns()+3*S<task["exclusive_until_ns"],"concurrent")
        require(anchor["metadata"]["labels"]=={"trg31.io/target":c["Workload"],"trg31.io/manager":"controller31",
                "trg31.io/assessment":owner["assessment"]["metadata"]["uid"],
                "trg31.io/workload":owner["deployment"]["metadata"]["uid"]},"anchor_labels")
        proof=dict(b["data"],journal_uid=b["metadata"]["uid"],journal_rv=b["metadata"]["resourceVersion"],
                   anchor=anchor["data"]["record"],anchor_rv=anchor["metadata"]["resourceVersion"],
                   payload_b64=task["payload_b64"],source_signature=task["source_signature"])
        return pod,proof,owner


class Bridge:
    """One non-resumable session per NV arm. Writer/reader callbacks are trusted
    private coordinator functions; a failed write or a timeout stops this object."""
    def __init__(self,run,cfg,node,api,observe,emit):
        if run.startswith("nv32h-"):
            from http_plan import positions as http_positions
            allowed=[p for p in http_positions() if p["stimulus"]=="quarantine"]
            self.actions=("withdraw","restore")
        else:
            allowed=positions()
            self.actions=ACTIONS
        require(run in {p["id"] for p in allowed if p["arm"]=="NeuVector"} and NAME.fullmatch(node),"trial")
        self.run,self.cfg,self.node=run,cfg,node
        self.api,self.observe,self.emit=api,observe,emit
        self.done=[]
        self.halted=False

    def apply(self,action,uid):
        require(not self.halted and len(self.done)<len(self.actions) and action==self.actions[len(self.done)],"order")
        self.halted=True
        start=stamp()
        cpu=time.process_time_ns()
        calls=[]
        def ask(cid,op):
            left=stamp()
            self.emit(dict(kind="intent",action=action,operation=op,endpoint=sha(cid.encode()),at=left))
            try:
                reply=self.api.call(cid,op)
            except Exception:
                self.emit(dict(kind="interrupted",action=action,operation=op,at=stamp()))
                raise ValueError("controller_interrupted") from None
            event=dict(kind="response",action=action,operation=op,endpoint=sha(cid.encode()),
                       start=left,end=stamp(),code=200,projection=project(reply,op))
            self.emit(event)
            calls.append(event)
            return reply
        def snapshot():
            # observe re-reads the live journal/anchor and Pod, and checks
            # Deployment -> ReplicaSet -> Pod UID, cluster, lock and deadlines.
            pod,proof,owner=self.observe(action,uid)
            rec=verify_record(self.cfg,proof,action,time.time_ns())
            verify_lineage(pod,owner,self.cfg,rec)
            app=identity(pod,self.cfg,uid,self.run,self.node)
            return pod["metadata"]["name"],app,rec
        name,app,decision=snapshot()
        endpoint,old,state,agent=lookup(ask,app,name,self.node)
        require(old==(action=="restore") and (state=="quarantined")==old,"ownership")
        if self.done:
            prev=self.done[-1]
            require((uid!=prev["uid"])==(action=="replacement") and
                (endpoint!=prev["endpoint"])==(action=="replacement") and
                (app!=prev["app"])==(action=="replacement") and
                prev["agent"]==agent and prev["decision"]["Binding"]==decision["Binding"],"wrong_instance")
            if action=="replacement":
                require(decision["Generation"]>=prev["decision"]["Generation"] and
                        decision["Digest"]==prev["decision"]["Digest"],"withdrawal_changed")
            else:
                require(decision["Generation"]>prev["decision"]["Generation"] and
                        decision["Version"]>prev["decision"]["Version"] and
                        nanos(decision["Issued"])>nanos(prev["decision"]["Issued"]),"restore_stale")
        require((name,app,decision)==snapshot(),"changed_before_patch")
        ask(endpoint,"restore" if old else "withdraw")
        for _ in range(8):
            current,requested,current_state,observation_agent=lookup(ask,app,name,self.node)
            require(current==endpoint and observation_agent==agent,"changed_sandbox")
            if requested!=old and (current_state=="quarantined")==requested:
                break
            time.sleep(.125)
        else:
            raise ValueError("unconfirmed_controller_state")
        require((name,app,decision)==snapshot(),"changed_after_patch")
        self.emit(dict(kind="observed",action=action,start=start,end=stamp(),calls=len(calls),
                       generation=decision["Generation"],pod_sha256=sha(uid.encode()),
                       app_sha256=sha(app.encode()),sandbox_sha256=sha(endpoint.encode()),
                       quarantine=requested,state=current_state,adapter_cpu_ns=time.process_time_ns()-cpu))
        self.done.append(dict(uid=uid,endpoint=endpoint,app=app,decision=decision,agent=agent))
        self.halted=False
