"""P3. Kind/WSL variant for TRG, one deployment per digest. No cleanup authority.

The caller supplies the campaign lock, isolated namespace, quota, operator,
loopback proxy, installed image digests, capacity checks and cleanup by UID.
"""
from __future__ import annotations

import collections
import concurrent.futures
import ipaddress
import gzip
import hashlib
import uuid
import json
import math
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import threading
import time

from . import p5_live as base
from . import p5_source,p3_follow

BASE = Path(__file__).resolve().parents[1]
LABEL, SLOT = base.LABEL, base.APP
require, stamp = base.require, base.stamp
NODES = ("trg-suite-3b4e2d1-worker", "trg-suite-3b4e2d1-worker2")
SIZES = (10, 20, 40, 80)
WORKERS = (1, 2, 4, 8)
HORIZONS = (5, 10, 30, 60)
NS = 10**9
GAP = 750_000_000
POLL = .250
FOLLOW = 3
STRATEGY = "PeriodicUniform"
REF = re.compile(r"[A-Za-z0-9._:/-]+@sha256:([a-f0-9]{64})")


def plan(seed=20261227, blocks=10):
    require(type(blocks) is int and 1 <= blocks <= 10, "block count")
    rng = random.Random(f"trg.p3.{seed}")
    out = []
    for block in range(1,blocks+1):
        cells = [(size, workers) for size in SIZES for workers in WORKERS]
        rng.shuffle(cells)
        for size, workers in cells:
            out.append(dict(experiment="P3", block=block, trial=len(out)+1, size=size, workers=workers))
    return out


def refs_for(images, pilot):
    require(len(images) in SIZES or (pilot and 2 <= len(images) < 10), "wave size")
    require(all(REF.fullmatch(x) for x in images) and
            len({REF.fullmatch(x)[1] for x in images}) == len(images),
            "distinct pinned artifacts required")
    return {f"d{i:03}": image for i, image in enumerate(images)}


def manifests(namespace, campaign, refs, public, *, rotation=0):
    require(campaign == base.CAMPAIGN and re.fullmatch(r"trg-[a-z0-9-]{1,58}[a-z0-9]",namespace),
            "dedicated namespace and campaign required")
    cfg = dict(apiVersion="v1", kind="ConfigMap",
               metadata=dict(name=base.SOURCE_NAME,namespace=namespace,labels={LABEL:campaign}),
               data=dict(baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=public))
    deps, atas = [], []
    for idx, (slot, ref) in enumerate(refs.items()):
        selector = {LABEL:campaign, SLOT:slot}
        m = dict(name="p3-"+slot,namespace=namespace,labels=selector)
        c = dict(name="target",image=ref,imagePullPolicy="IfNotPresent",command=["sleep","3600"],
                 resources=dict(requests=dict(cpu="5m",memory="4Mi"),
                                limits=dict(cpu="100m",memory="32Mi")),
                 securityContext=dict(allowPrivilegeEscalation=False,capabilities=dict(drop=["ALL"]),
                                      readOnlyRootFilesystem=True))
        pod = dict(serviceAccountName="workload",automountServiceAccountToken=False,
                   securityContext=dict(runAsNonRoot=True,runAsUser=65534,
                                        seccompProfile=dict(type="RuntimeDefault")),
                   terminationGracePeriodSeconds=0,containers=[c],
                   nodeSelector={"kubernetes.io/hostname":NODES[(idx+rotation)%2]})
        spec = dict(replicas=1,selector=dict(matchLabels=selector),
                    template=dict(metadata=dict(labels=selector),spec=pod))
        deps.append(dict(apiVersion="apps/v1",kind="Deployment",metadata=m,spec=spec))
        spec = dict(artifactRef=ref,schedulingStrategy=STRATEGY,criticality="Medium",
                    stalenessBudget="3s",sources=[dict(type="ControlledEvidence",
                    degradedCeiling="15s",untrustedCeiling="1m0s")],
                    enforcementPolicy=dict(onRevoked="evict",onDegraded="audit",onUntrusted="audit"),
                    workload=dict(kind="Deployment",name=m["name"],namespace=namespace))
        atas.append(dict(apiVersion=base.ATA,kind="ArtifactTrustAssessment",metadata=m,spec=spec))
    return cfg, deps, atas


def complete(data, kind):
    require(data["kind"]==kind+"List" and data["metadata"]["resourceVersion"],"wrong API kind")
    return base.listing(data)


def node_state(data):
    out = {}
    for node in complete(data,"Node"):
        m, spec, status = node["metadata"],node["spec"],node["status"]
        name = m["name"]
        if name not in NODES:
            continue
        conditions = {k["type"]:k["status"] for k in status["conditions"]}
        require(conditions.get("Ready")=="True" and not spec.get("unschedulable") and
                not m.get("deletionTimestamp") and
                all(conditions.get(c)=="False" for c in ("DiskPressure","MemoryPressure","PIDPressure")),
                "node unavailable or under pressure")
        require(m["labels"]["kubernetes.io/hostname"]==name and m["uid"], "unstable node identity")
        cidr = ipaddress.ip_network(spec["podCIDR"])
        out[name] = dict(uid=m["uid"],conditions=conditions,pod_cidr=str(cidr),
                         addresses=cidr.num_addresses-4,allocatable=status["allocatable"])
    require(set(out)==set(NODES) and len({x["uid"] for x in out.values()})==2,"need two kind workers")
    return out


def capacity(nodes, counts, quotas, placements):
    for name in NODES:
        need = collections.Counter(placements.values())[name]
        used = counts.get(name,0)
        cap = min(int(nodes[name]["allocatable"]["pods"]),nodes[name]["addresses"])
        require(need > 0 and need+used+2 <= cap, "insufficient estimated Pod or IP headroom")
    limited = False
    for quota in quotas:
        hard, used = quota.get("hard",{}),quota.get("used",{})
        for key in ("pods","count/pods"):
            if key in hard:
                limited = True
                require(int(hard[key])-int(used[key])>=len(placements), "insufficient pod quota")
    require(limited,"pod quota not observed")


def compact_nodes_usage(data):
    node=data["node"]
    return dict(name=node["nodeName"],cpu=node.get("cpu"),memory=node.get("memory"),
                fs_available=(node.get("fs") or {}).get("availableBytes"))


def usage_error(stderr):
    """Fixed labels only. Never copy kubectl output or content of other Pods."""
    text=stderr.decode("utf-8",errors="replace").lower()
    for tag,words in (
          ("access_denied",("unauthorized","forbidden","certificate","x509")),
          ("deadline",("timeout","timed out","deadline exceeded","context canceled")),
          ("rate_limited",("too many requests","toomanyrequests","429")),
          ("temporarily_unavailable",("serviceunavailable","unavailable","internalerror","internal error",
                                     "failed to get","failed to list","cannot get","cgroup","stats summary")),
          ("connection_reset",("reset by peer","unexpected eof","connection refused"))):
        if any(k in text for k in words):
            return tag
    return "nonzero_unclassified"


TRANSIENT_USAGE={"deadline","rate_limited","temporarily_unavailable","connection_reset"}


def validate_usage(item,name):
    require(item["name"]==name,"wrong kubelet")
    for group,key in (("cpu","usageCoreNanoSeconds"),("memory","workingSetBytes")):
        v=item[group].get(key)
        require(type(v) is int and v>=0 and item[group].get("time"),"incomplete node sample")
    return item


def metric_view(text):
    """Select controller-local metrics only. Retain the full selected series for replay."""
    names = ("process_start_time_seconds","process_cpu_seconds_total","process_resident_memory_bytes",
             "trustgap_collector_calls_total","trustgap_collector_calls_skipped_total",
             "workqueue_depth","workqueue_retries_total","workqueue_adds_total",
             "controller_runtime_reconcile_total","controller_runtime_reconcile_errors_total",
             "controller_runtime_max_concurrent_reconciles","controller_runtime_active_workers",
             "rest_client_requests_total","rest_client_request_retries_total",
             "workqueue_queue_duration_seconds_sum","workqueue_queue_duration_seconds_count",
             "workqueue_work_duration_seconds_sum","workqueue_work_duration_seconds_count",
             "trustgap_reconcile_phase_duration_seconds_sum","trustgap_reconcile_phase_duration_seconds_count",
             "rest_client_rate_limiter_duration_seconds_sum","rest_client_rate_limiter_duration_seconds_count",
             "rest_client_request_duration_seconds_sum","rest_client_request_duration_seconds_count")
    out = {}
    for row in text.splitlines():
        if not row or row[0]=="#":
            continue
        k = re.split("[ {]",row,maxsplit=1)[0]
        if k not in names:
            continue
        full, value = row.rsplit(None,1)
        require(full not in out and math.isfinite(float(value)),"ambiguous metrics")
        out[full]=float(value)
    require(out.get("process_start_time_seconds",0)>0,"no controller identity")
    return out


def operator_check(rows,allow_legacy=False):
    ids=[row["result"].get("operator_identity") for row in rows]
    prometheus=[row["result"]["process_start_time_seconds"] for row in rows]
    require(rows and all(math.isfinite(x) and x>0 for x in prometheus),"bad process metric")
    if all(x is None for x in ids):
        require(allow_legacy and len(set(prometheus))==1,"controller restarted or identity absent")
        return {}
    require(len(set(ids))==1 and isinstance(ids[0],str) and
            re.fullmatch(r"[a-f0-9-]{36}:[1-9][0-9]*:[1-9][0-9]*",ids[0]),"operator changed")
    return dict(operator_identity=ids[0],prometheus_start_range_s=[min(prometheus),max(prometheus)])


def metric_summary(rows):
    a,b=rows[0]["result"],rows[-1]["result"]
    identity=operator_check(rows,allow_legacy=True)
    def select(group,k,**wanted):
        entries=[v for label,v in group.items() if label.partition("{")[0]==k and
                 all(f'{key}="{value}"' in label for key,value in wanted.items())]
        return sum(entries) if entries else None
    def delta(k,**wanted):
        x,y=select(a,k,**wanted),select(b,k,**wanted)
        if x is None or y is None:
            return None
        require(y>=x,"counter reset")
        return y-x
    def high(k):
        vals=[select(r["result"],k) for r in rows]
        return max((v for v in vals if v is not None),default=None)
    def duration(k,**wanted):
        seconds=delta(k+"_sum",**wanted)
        n=delta(k+"_count",**wanted)
        return dict(total_s=seconds,n=n,mean_s=seconds/n if n and seconds is not None else None)
    return dict(**identity,samples=len(rows),start_ns=rows[0]["end"]["mono_ns"],end_ns=rows[-1]["end"]["mono_ns"],
                cpu_s=delta("process_cpu_seconds_total"),rss_peak_bytes=high("process_resident_memory_bytes"),
                queue_depth_peak=high("workqueue_depth"),active_peak=high("controller_runtime_active_workers"),
                workers=high("controller_runtime_max_concurrent_reconciles"),
                api_calls=delta("rest_client_requests_total"),api_429=delta("rest_client_requests_total",code="429"),
                retries=delta("workqueue_retries_total"),api_retries=delta("rest_client_request_retries_total"),
                errors=delta("controller_runtime_reconcile_errors_total"),
                collector_calls=delta("trustgap_collector_calls_total",source_type="ControlledEvidence",
                                      scheduling_strategy=STRATEGY),
                queue=duration("workqueue_queue_duration_seconds"),
                work=duration("workqueue_work_duration_seconds"),
                api_duration=duration("rest_client_request_duration_seconds"),
                throttle=duration("rest_client_rate_limiter_duration_seconds"),
                phases={k:duration("trustgap_reconcile_phase_duration_seconds",phase=k)
                        for k in ("collector","verification","status_update","reconcile_total")})


class Track:
    """Track complete list absence, including transient negatives and recurrence."""
    def __init__(self):
        self.last = self.first = self.start = self.confirmed = None
        self.gaps = self.reappearances = 0

    def add(self,row,present):
        t = row["end"]["mono_ns"]
        if row["status"]!="OK" or present is None:
            self.start = self.confirmed = self.last = None
            self.gaps+=1
            return
        if self.last is not None:
            require(t > self.last,"out-of-order Pod calls")
            if t-self.last>GAP:
                self.start = self.confirmed = None
                self.gaps+=1
        self.last=t
        if present:
            self.reappearances+=int(self.start is not None)
            self.start = self.confirmed = None
        else:
            if self.first is None:
                self.first=row
            if self.start is None:
                self.start=row
            if (self.confirmed is None and
                    row["start"]["mono_ns"]-self.start["end"]["mono_ns"] >= NS):
                self.confirmed=row


class Wave(base.Arm):
    """Reuse the pinned namespace/HTTP client, signed verification and journal of P5."""
    def __init__(self,path,journal,**kwargs):
        self.__dict__.update(kwargs)
        self.refs = refs_for(self.images,self.pilot)
        self.size = len(self.images)
        self.path,self.journal=path,journal
        self.lock=threading.Lock()
        self.seq=0
        self.meta=dict(experiment="P3",target="kind-wsl",campaign=self.campaign,
                       attempt_id=self.attempt,namespace=self.namespace,pilot=self.pilot,
                       block=self.block,size=self.size,workers=self.workers,host=socket.gethostname(),
                       clock_resolution_s={k:time.get_clock_info(k).resolution for k in ("time","monotonic")})
        self.atapath=f"/apis/{base.ATA}/namespaces/{self.namespace}/artifacttrustassessments"
        self.core=f"/api/v1/namespaces/{self.namespace}"
        self.deppath=f"/apis/apps/v1/namespaces/{self.namespace}/deployments"
        self.deployments,self.uids={},{}
        self.tracks={slot:Track() for slot in self.refs}
        self.revoked=set()
        self.scaled=set()
        self.initial={}
        self.rotation = ((self.block or 1)-1)%2
        self.placements = {slot:NODES[(i+self.rotation)%2] for i,slot in enumerate(self.refs)}

    def guard(self):
        require(not self.srv.journal.failed.is_set(),"source journal failed")
        require(time.monotonic() < self.deadline,"wave exceeded runtime")
        from . import lab
        lab.check_space()
        return self.call("nodes","/api/v1/nodes",view=node_state)["result"]

    def preflight(self):
        self.check_target()
        expected = json.loads((BASE/"inventory/cluster-id.json").read_text(encoding="utf-8-sig"))
        uid=self.call("cluster-uid","/api/v1/namespaces/kube-system",
                      view=lambda obj: obj["metadata"]["uid"])["result"]
        require(uid==expected["system_uid"],"unexpected kind cluster")
        nodes=self.guard()
        counts=self.call("node-counts","/api/v1/pods",view=lambda obj: dict(collections.Counter(
            p["spec"].get("nodeName") for p in complete(obj,"Pod")
            if p["spec"].get("nodeName") in NODES)))["result"]
        for _ in range(10):
            quotas = self.call("quotas",self.core+"/resourcequotas",view=lambda obj:
                               [q.get("status",{}) for q in complete(obj,"ResourceQuota")])["result"]
            if quotas and all(q.get("used") for q in quotas):
                break
            time.sleep(.25)
        capacity(nodes,counts,quotas,self.placements)
        self.system_id=uid
        self.node_ids={k:v["uid"] for k,v in nodes.items()}
        for name in NODES:
            self.usage(name)
        self.process_id=None
        self.metrics()

    def _save_usage(self,row):
        with self.lock:
            self.usage_journal.write(json.dumps(row,separators=(",",":"),allow_nan=False)+"\n")
            self.usage_journal.flush()

    def usage(self,name):
        require(name in NODES and self.context==base.TARGET,"unexpected kubelet")
        cmd=["kubectl","--context",self.context,"--kubeconfig",str(self.kubeconfig),
             "--cache-dir",str(BASE/"tmp"/"p3-kubecache"),("--request-timeout=20s" if self.size==80 else "--request-timeout=8s"),
             "get","--raw","/api/v1/nodes/"+name+"/proxy/stats/summary?only_cpu_and_memory=true"]
        sample=uuid.uuid4().hex
        for retry,delay in enumerate((0,.5,1.5)):
            if delay:
                time.sleep(delay)
            start=stamp()
            event=uuid.uuid4().hex
            rc,error,diagnostic,item=None,None,None,None
            try:
                cp=subprocess.run(cmd,capture_output=True,timeout=(23 if self.size==80 else 11))
                rc=cp.returncode
                if rc:
                    diagnostic=hashlib.sha256(cp.stderr).hexdigest()
                    error=usage_error(cp.stderr)
                else:
                    item=validate_usage(compact_nodes_usage(json.loads(cp.stdout)),name)
            except subprocess.TimeoutExpired:
                error="deadline"
            except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
                error=type(exc).__name__
            end=stamp()
            self._save_usage(dict(self.meta,event_id=event,sample_id=sample,retry=retry,node=name,
                              kind="kubelet_cpu_memory",only_cpu_and_memory=True,start=start,end=end,
                              returncode=rc,status="OK" if not error else "UNKNOWN",error=error,
                              stderr_sha256=diagnostic,result=item))
            if not error:
                if retry:
                    # An independent node API read must corroborate the same identity and health.
                    live=self.guard()
                    require(live[name]["uid"]==self.node_ids[name],"node changed during retry")
                self.log("usage",start,end,result=dict(item,usage_event=event,retry=retry))
                return
            if error not in TRANSIENT_USAGE or retry==2:
                self.log("usage",start,end,rc=rc or 1,error=error)
                raise ValueError("kubelet stats unavailable: "+error)

    def metrics(self):
        from . import lab
        ident=lab.operator_identity()
        def checked(text):
            require(self.process_id in (None,ident) and lab.operator_identity()==ident,"operator changed")
            return dict(metric_view(text),operator_identity=ident)
        r=self.call("metrics","/metrics",port=self.metrics_port,plaintext=True,view=checked)
        s=r["result"]
        self.process_id=ident
        concurrency=[v for k,v in s.items() if k.startswith("controller_runtime_max_concurrent_reconciles{")]
        require(not concurrency or concurrency==[self.workers], "worker count mismatch")
        return r

    def assess(self,before):
        def view(data):
            items=complete(data,"ArtifactTrustAssessment")
            require(len(items)==self.size,"incomplete ATA population")
            out={}
            for obj in items:
                m,spec,status=obj["metadata"],obj["spec"],obj.get("status",{})
                slot=m["labels"][SLOT]
                w=spec["workload"]
                require(slot in self.refs and slot not in out and m["uid"]==self.uids[slot] and
                        m["namespace"]==self.namespace and m["labels"][LABEL]==self.campaign and
                        m["generation"]==1 and not m.get("deletionTimestamp") and
                        w==dict(kind="Deployment",namespace=self.namespace,name="p3-"+slot) and
                        spec["artifactRef"]==self.refs[slot],"ATA scope changed")
                src=status.get("sourceStates",[])
                trusted=(status.get("observedGeneration")==1 and len(src)==1 and
                         src[0]["type"]=="ControlledEvidence" and src[0].get("observed") and
                         src[0].get("lastCheckedAt") and src[0].get("evidenceTimestamp") and
                         src[0].get("state")==status.get("trustState"))
                state=status.get("trustState") if trusted else None
                action=status.get("currentEnforcementAction")
                if before:
                    require(state in (None,"TRUSTED") and not action,"premature state or action")
                out[slot]=dict(uid=m["uid"],rv=m["resourceVersion"],state=state,action=action,
                               transition=status.get("lastTransition",{}).get("timestamp"),
                               checked=src[0].get("lastCheckedAt") if trusted else None)
            return out
        row=self.call("assessments",self.atapath,view=view)
        if not before:
            self.revoked={k for k,v in row["result"].items()
                          if v["state"]=="REVOKED" and v["action"]=="evict"}
        return row

    def owners(self,before):
        def compact(data):
            out={}
            for d in complete(data,"Deployment"):
                m,s=d["metadata"],d["spec"]
                slot=m["labels"][SLOT]
                require(slot in self.refs and slot not in out and
                        m["namespace"]==self.namespace and m["uid"]==self.deployments[slot]
                        and not m.get("deletionTimestamp") and m["labels"][LABEL]==self.campaign
                        and s["selector"]==dict(matchLabels={LABEL:self.campaign,SLOT:slot})
                        and s["template"]["spec"]["containers"][0]["image"]==self.refs[slot],
                        "Deployment scope changed")
                count=s["replicas"]
                marker=m.get("annotations",{}).get("trustgap.io/evict-scaled-to-zero")
                require(count in (0,1) and (not before or (count==1 and not marker)),"unexpected scale")
                out[slot]=dict(uid=m["uid"],rv=m["resourceVersion"],desired=count,marker=marker)
            require(len(out)==self.size,"missing deployment")
            return out
        row=self.call("deployments",self.deppath,view=compact)
        self.scaled={k for k,v in row["result"].items() if v["desired"]==0 and v["marker"]=="true"}
        return row

    def pods(self,before):
        def compact(data):
            items=complete(data,"Pod")
            for obj in items:
                s=obj["spec"]
                require(len(s["containers"])==1 and s["serviceAccountName"]=="workload"
                        and s["terminationGracePeriodSeconds"]==0,"unexpected Pod profile")
            rows=base.compact_pods(data)
            for x in rows:
                slot=x["slot"]
                require(slot in self.refs and x["namespace"]==self.namespace and
                        x["campaign"]==self.campaign and x["ref"]==self.refs[slot] and x["uid"]
                        and x["node"] in (None,self.placements[slot]),"Pod outside test cohort")
                if x["containers"] and x["containers"][0].get("imageID"):
                    runtime=x["containers"][0]["imageID"].split("@")[-1].split("://")[-1]
                    allowed=self.image_ids.get(x["ref"],[x["ref"].split("@")[1]])
                    require(runtime in allowed,"unverified running image digest")
            return rows
        row=self.call("pods",self.core+"/pods",view=compact)
        live=row["result"]
        if before:
            ready={}
            for x in live:
                slot=x["slot"]
                require(not x["deletion"] and slot not in ready,"initial duplicate or terminating Pod")
                if len(x["containers"])!=1:
                    continue
                c=x["containers"][0]
                if (x["phase"]=="Running" and x["node"] and c["ready"] and c["running"]
                        and c["imageID"] and c["id"] and c["restarts"]==0):
                    ready[slot]=x
            if self.initial:
                require(self.initial==ready and len(live)==self.size, "initial cohort changed")
            if len(ready)==self.size:
                require(len(live)==self.size and
                        len({x["uid"] for x in live})==self.size and
                        len({x["containers"][0]["id"] for x in live})==self.size and
                        {x["node"] for x in live}==set(NODES),"wrong Pod or node population")
                self.initial=ready
        else:
            present={x["slot"] for x in live}
            for slot,track in self.tracks.items():
                track.add(row,slot in present)
        return row

    def setup(self):
        self.deadline=time.monotonic()+360
        self.preflight()
        cfg,deps,atas=manifests(self.namespace,self.campaign,self.refs,self.public,rotation=self.rotation)
        now=stamp()
        self.log("plan",now,now,result=dict(refs=self.refs,placements=self.placements,
                 pod_profile=deps[0]["spec"]["template"]["spec"],ata_spec=atas[0]["spec"],
                 horizon_s=HORIZONS,poll_s=POLL,stable_s=1,gap_ns=GAP,follow_s=FOLLOW))
        self.create(self.core+"/configmaps",cfg)
        for i,(slot,obj) in enumerate(zip(self.refs,deps)):
            if i and i%10==0:
                self.guard()
            self.deployments[slot]=self.create(self.deppath,obj)
        deadline=time.monotonic()+100
        k=0
        while not self.initial:
            self.pods(True)
            if self.initial:
                break
            require(time.monotonic()<deadline,"initial workloads failed readiness")
            if k%4==0:
                self.guard()
            time.sleep(.50)
            k+=1
        self.owners(True)
        for i,(slot,obj) in enumerate(zip(self.refs,atas)):
            if i and i%10==0:
                self.guard()
            self.uids[slot]=self.create(self.atapath,obj)
        trusted_from=None
        deadline=time.monotonic()+75
        k=0
        while True:
            sample=self.assess(True)
            if all(x["state"]=="TRUSTED" for x in sample["result"].values()):
                if trusted_from is None:
                    trusted_from=time.monotonic()
                self.pods(True)
                if time.monotonic()-trusted_from>=1:
                    break
            else:
                trusted_from=None
            require(time.monotonic()<deadline,"initial assessments unavailable")
            if k%8==0:
                self.guard()
            time.sleep(POLL)
            k+=1
        with self.srv.journal.lock:
            entries=list(self.srv.journal.records)
        verified=set()
        for event in entries:
            if event["route"]=="get" and event["status"]=="OK":
                self.verify(event["record"],event["subject"],"trusted")
                verified.add(event["subject"])
        require(verified==set(self.images),"initial signed reads incomplete")
        self.guard()
        self.owners(True)
        self.journal.flush()
        os.fsync(self.journal.fileno())

    def measure(self):
        barrier=threading.Barrier(self.size+1,timeout=12)
        def trigger(slot):
            barrier.wait()
            return self.revoke(dict(slot=slot,event_id="rev-"+self.attempt+"-"+slot))
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.size) as pool:
            jobs=[pool.submit(trigger,slot) for slot in self.refs]
            try:
                self.metrics()
                self.pods(True)
                baseline=self.assess(True)
                require(all(s["state"]=="TRUSTED" for s in baseline["result"].values()),"invalid baseline")
                release=stamp()
                self.log("barrier",release,release,result=dict(size=self.size))
                barrier.wait()
            except BaseException:
                barrier.abort()
                raise
            stop=None
            guard_due=next_stats=next_owner=0
            all_done=legacy=None
            window=p3_follow.Window()
            probes=[]
            while True:
                due=time.monotonic()
                require(due<self.deadline and not self.srv.journal.failed.is_set(),"instrument failed")
                if stop is None:
                    for job in jobs:
                        if job.done():
                            job.result()
                    if all(j.done() for j in jobs):
                        last=max(j.result()["end"]["mono_ns"] for j in jobs)
                        stop=last/NS+max(HORIZONS)
                pod=self.pods(False)
                state=self.assess(False)
                if due>=next_owner:
                    dep=self.owners(False)
                    next_owner=due+.5
                if due>=guard_due:
                    nodes=self.guard()
                    require({k:v["uid"] for k,v in nodes.items()}==self.node_ids,"node identity changed")
                    self.metrics()
                    guard_due=due+1
                for probe in probes:
                    if probe.done():
                        probe.result()
                if due>=next_stats and all(p.done() for p in probes):
                    probes=[pool.submit(self.usage,name) for name in NODES]
                    next_stats=due+3
                ready=(len(self.revoked)==len(self.scaled)==self.size and
                       all(t.confirmed for t in self.tracks.values()))
                closed=window.observe(pod,ready,max(state["end"]["mono_ns"],dep["end"]["mono_ns"]))
                now=stamp()
                self.log("follow_cycle",now,now,result=dict(pods=pod["event_id"],window=window.result(pod)))
                if stop is not None:
                    if ready:
                        if all_done is None:all_done=time.monotonic()
                    else:all_done=None
                    if legacy is None and (due>=stop or (ready and time.monotonic()>=all_done+FOLLOW)):
                        legacy=now
                        self.log("legacy_cut",now,now,result=dict(pods=pod["event_id"],ready=ready))
                    if legacy and (closed or due>=min(stop+10,legacy["mono_ns"]/NS+10)):break
                time.sleep(max(0,due+POLL-time.monotonic()))
            for job in jobs+probes:
                job.result()
        self.owners(False)
        self.metrics()
        self.guard()


def analyze(rows,source,public):
    """Rebuild one fully observed wave. A successful runner can still return incomplete revocation."""
    grouped=collections.defaultdict(list)
    require(rows and all(r["status"]=="OK" and r["returncode"]==0 for r in rows),"failed calls")
    require([r["seq"] for r in rows]==list(range(1,len(rows)+1)) and
            len({r["event_id"] for r in rows})==len(rows),"sequence mismatch")
    meta={k:rows[0][k] for k in ("experiment","target","campaign","attempt_id","namespace",
                                "pilot","block","size","workers","host","clock_resolution_s")}
    for row in rows:
        require(all(row[k]==v for k,v in meta.items()),"mixed attempts")
        require(row["end"]["mono_ns"]>=row["start"]["mono_ns"] and
                row["end"]["utc_ns"]>=row["start"]["utc_ns"],"invalid call duration")
        grouped[row["name"]].append(row)
    require(len(grouped["plan"])==len(grouped["barrier"])==1,"missing common barrier")
    order=grouped["plan"][0]["result"]
    marker=grouped["barrier"][0]
    refs=order["refs"]
    n=len(refs)
    require(n==meta["size"] and refs==refs_for(list(refs.values()),meta["pilot"]),"bad plan")
    def before(k):
        return [r for r in grouped[k] if r["seq"]<marker["seq"]][-1]
    def after(k):
        return [r for r in grouped[k] if r["seq"]>marker["seq"]]
    baseline=before("pods")["result"]
    init={p["slot"]:p for p in baseline}
    require(len(baseline)==n and set(init)==set(refs) and
            len({p["uid"] for p in baseline})==n and set(x["node"] for x in baseline)==set(NODES),
            "initial pod denominator")
    assessments=before("assessments")["result"]
    deployments=before("deployments")["result"]
    require(set(assessments)==set(deployments)==set(refs) and
            len({x["uid"] for x in assessments.values()})==n and
            len({x["uid"] for x in deployments.values()})==n,"initial object denominator")
    for slot,x in init.items():
        c=x["containers"][0]
        require(x["ref"]==refs[slot] and x["node"]==order["placements"][slot] and
                x["namespace"]==meta["namespace"] and x["campaign"]==meta["campaign"] and
                not x["deletion"] and x["phase"]=="Running" and c["ready"] and c["running"]
                and c["restarts"]==0 and c["imageID"] and c["id"] and
                assessments[slot]["state"]=="TRUSTED" and not assessments[slot]["action"] and
                deployments[slot]["desired"]==1 and not deployments[slot]["marker"],"invalid initial state")
    for k in ("assessments","deployments"):
        before_map=before(k)["result"]
        for row in after(k):
            require(set(row["result"])==set(refs) and all(row["result"][s]["uid"]==before_map[s]["uid"]
                    for s in refs),"object identity drift")
    calls=grouped["revoke"]
    revocations={r["result"]["event"]["slot"]:r for r in calls}
    require(set(revocations)==set(refs) and len(calls)==n,"unissued revocations")
    trusted=set()
    observed=collections.defaultdict(list)
    writes={}
    inv={ref:slot for slot,ref in refs.items()}
    for record in source:
        require(record["attempt"]==meta["attempt_id"] and record["campaign"]==meta["campaign"],
                "source attempt mismatch")
        if record["route"] not in ("get","revoke") or record["status"]!="OK":
            continue
        ref=record["subject"]
        signed=record["record"]
        statement=signed["statement"]
        require(record["returncode"]==0 and record["http_code"]==200 and ref in inv and
                signed["signing_key_b64"]==public and p5_source.source.verify_statement(signed)
                and statement["subject"]==ref and (statement["status"],statement["version"]) in
                {("trusted",1),("revoked",2)},"invalid signed source event")
        slot=inv[ref]
        if record["route"]=="revoke":
            require(slot not in writes and statement["version"]==2,"unexpected source change")
            writes[slot]=record
        elif statement["version"]==1:
            if record["end"]["mono_ns"]<=marker["start"]["mono_ns"]:
                trusted.add(slot)
        else:
            observed[slot].append(record)
    require(trusted==set(writes)==set(refs),"signed baseline or mutation incomplete")
    tracks={s:Track() for s in refs}
    replacements=collections.defaultdict(set)
    for row in after("pods"):
        present=set()
        for p in row["result"]:
            k=p["slot"]
            require(p["ref"]==refs[k] and p["namespace"]==meta["namespace"]
                    and p["campaign"]==meta["campaign"],"unexpected running cohort")
            present.add(k)
            if p["uid"]!=init[k]["uid"]:
                replacements[k].add(p["uid"])
        for k,t in tracks.items():
            t.add(row,k in present)
    participation=[]
    for slot,ref in refs.items():
        trigger=revocations[slot]
        write=writes[slot]
        signed=write["record"]
        st=signed["statement"]
        issued=base.utc_ns(st["issued_at"])
        committed=base.utc_ns(signed["server_committed_at"])
        require(trigger["result"]["issued_at"]==st["issued_at"] and
                trigger["result"]["server_committed_at"]==signed["server_committed_at"] and
                marker["end"]["mono_ns"]<=trigger["start"]["mono_ns"] and
                trigger["start"]["utc_ns"]-1000<=issued<=committed<=trigger["end"]["utc_ns"]+1000,
                "source times outside request")
        got=sorted(observed[slot],key=lambda r:r["end"]["mono_ns"])
        require(all(r["record"]["payload_sha256"]==signed["payload_sha256"] for r in got),
                "revoked statement changed")
        detection=[r for r in after("assessments") if r["result"][slot]["state"]=="REVOKED"]
        scaling=[r for r in after("deployments") if r["result"][slot]["desired"]==0 and
                 r["result"][slot]["marker"]=="true"]
        last=after("assessments")[-1]["result"][slot]
        last_dep=after("deployments")[-1]["result"][slot]
        track=tracks[slot]
        def delay(r):
            return None if r is None else (r["end"]["utc_ns"]-issued)/NS
        state=detection[0] if detection else None
        scale=scaling[0] if scaling else None
        require(not state or got,"missing revoked source read")
        state_seen=bool(last["state"]=="REVOKED" and last["action"]=="evict")
        scaled=bool(last_dep["desired"]==0 and last_dep["marker"]=="true")
        verification=None
        if state_seen and scaled and track.confirmed:
            verification=max((state,scale,track.confirmed),key=lambda r:r["end"]["mono_ns"])
        participation.append(dict(slot=slot,ref=ref,uid=init[slot]["uid"],node=init[slot]["node"],
            image_id=init[slot]["containers"][0]["imageID"],container_id=init[slot]["containers"][0]["id"],
            t0_ns=issued,committed_ns=committed,trigger_event=trigger["event_id"],source_event=write["event_id"],
            first_read_s=delay(got[0]) if got else None,state_seen_s=delay(state),scale_seen_s=delay(scale),
            first_absence_s=delay(track.first),stable_first_s=delay(track.start),
            api_confirmation_s=delay(track.confirmed),verified_s=delay(verification),
            state_event=state["event_id"] if state else None,scale_event=scale["event_id"] if scale else None,
            api_event=track.confirmed["event_id"] if track.confirmed else None,
            replacements=sorted(replacements[slot]),reappearances=track.reappearances,gaps=track.gaps,
            final_state=last["state"],scale_zero=scaled,
            outcome="confirmed" if verification else
                    "observation_gap" if track.gaps and not track.confirmed else "incomplete"))
    require(all(x["verified_s"] is None or x["verified_s"]>=0 for x in participation),"clock ordering")
    begin=min(x["t0_ns"] for x in participation)
    latest=max(x["t0_ns"] for x in participation)
    def count_by(s):
        return sum(x["verified_s"] is not None and x["verified_s"]<=s for x in participation)
    verified=[x for x in participation if x["verified_s"] is not None]
    operator_check(grouped["metrics"],allow_legacy=meta["pilot"])
    metrics=metric_summary([before("metrics")]+after("metrics"))
    audit=p3_follow.audit([r for r in rows if r["seq"]>marker["seq"]],refs,Track)
    require(len(grouped["legacy_cut"])==1,"missing original horizon")
    legacy=grouped["legacy_cut"][0]
    audit["legacy"]=legacy["result"]
    older={s:Track() for s in refs}
    for r in after("pods"):
        if r["seq"]>legacy["seq"]:break
        present={item["slot"] for item in r["result"]}
        for k,t in older.items():t.add(r,k in present)
    audit["legacy_verdict"]=bool(legacy["result"]["ready"] and all(
        older[x["slot"]].confirmed and
        older[x["slot"]].confirmed["end"]["utc_ns"]-x["t0_ns"]<=60*NS and
        all(x[f] is not None and x[f]<=60 for f in ("state_seen_s","scale_seen_s")) for x in participation))
    return dict(meta,follow=audit,complete=True,variant="kind-wsl-api-grace0",
        status="ok" if count_by(max(HORIZONS))==n and audit["strict"] else "censored",
        effective=len(verified),all_effective=len(verified)==n,
        counts=dict(digests=n,assessments=len(assessments),deployments=len(deployments),
                    pods=len(baseline),nodes=dict(collections.Counter(p["node"] for p in baseline))),
        spread_s=(latest-begin)/NS,
        convergence_s=max((x["t0_ns"]-begin)/NS+x["verified_s"] for x in verified) if len(verified)==n else None,
        by_horizon={str(h):dict(confirmed=count_by(h),total=n) for h in HORIZONS},
        instrumentation=dict(api_lists={k:len(after(k)) for k in ("assessments","deployments","pods")},
                             source_gets=sum(x["route"]=="get" for x in source),
                             source_errors=sum(x["status"]!="OK" for x in source)),
        metrics=metrics,artifacts=participation)


def replay(path):
    import base64
    def load(file):
        opener=gzip.open if file.suffix==".gz" else open
        with opener(file,"rt",encoding="utf-8") as f:
            return [json.loads(line) for line in f]
    path=Path(path)
    require(path.is_absolute() and path.resolve()==path and path.parent in (BASE/"raw",BASE/"pilots"),
            "unexpected or linked attempt path")
    files=[path/"p3.jsonl.gz",path/"source/access.jsonl",path/"source/public.raw"]
    require(all(f.resolve()==f for f in files),"linked inputs")
    return analyze(load(files[0]),load(files[1]),base64.b64encode(files[2].read_bytes()).decode("ascii"))


def run(*, campaign, attempt, namespace, images, workers, pilot, kubeconfig, context=base.TARGET,
        metrics_port=18771, source_port=18773, proxy_port=18770, image_ids=None, block=None):
    """One local kind wave. Caller always owns cleanup in a finally clause."""
    args=locals().copy()
    require(campaign==base.CAMPAIGN and context==base.TARGET and
            (metrics_port,source_port,proxy_port)==(18771,18773,18770),"wrong target")
    require(type(workers) is int and workers in WORKERS and type(pilot) is bool,"worker or pilot")
    require(block is None or (type(block) is int and block>0),"bad block")
    refs_for(images,pilot)
    args["image_ids"]=image_ids or {}
    scope="pilots" if pilot else "raw"
    path=BASE/scope/p5_source.checked_id(attempt)
    require(path.resolve()==path,"linked attempt directory")
    path.mkdir(mode=0o700,exist_ok=False)
    with (gzip.open(path/"p3.jsonl.gz","xt",encoding="utf-8",compresslevel=2) as journal,
          (path/"p3-usage.jsonl").open("x",encoding="utf-8") as usage_journal):
        wave=Wave(path,journal,**args)
        wave.usage_journal=usage_journal
        try:
            with p5_source.make_server(scope,campaign,attempt,port=source_port,embedded=True,
                                       target="kind-wsl") as srv:
                # Avoid the small platform-default socket backlog at the common barrier.
                srv.socket.listen(2*max(SIZES))
                wave.srv=srv
                wave.public=srv.RequestHandlerClass.store.public_key_b64
                thread=threading.Thread(target=srv.serve_forever,kwargs=dict(poll_interval=.05))
                thread.start()
                try:
                    wave.setup()
                    wave.measure()
                finally:
                    srv.shutdown()
                    thread.join(10)
                require(not thread.is_alive() and not srv.journal.failed.is_set(),"source failed")
            journal.flush()
            os.fsync(journal.fileno())
            now=stamp()
            wave.log("captured",now,now,result=dict(n=len(images)))
        except BaseException as exc:
            now=stamp()
            wave.log("failed",now,now,rc=1,error=type(exc).__name__)
            raise
        finally:
            journal.flush()
            os.fsync(journal.fileno())
            usage_journal.flush()
            os.fsync(usage_journal.fileno())

    with (path/"p3.jsonl.gz").open("rb") as durable:
        os.fsync(durable.fileno())
    summary=replay(path)
    with (path/"p3-wave.jsonl").open("x",encoding="utf-8") as f:
        f.write(json.dumps(summary,allow_nan=False)+"\n")
        f.flush()
        os.fsync(f.fileno())
    return summary


def audit(path):
    """Independent post-run check and join with the operator's HTTP trace.
    Run after the caller has stopped the operator. Times are local to the same WSL host.
    """
    path=Path(path)
    summary=replay(path)
    with gzip.open(path/"p3.jsonl.gz","rt",encoding="utf-8") as f:
        rows=[json.loads(line) for line in f]
    require(rows[-1]["name"]=="captured","no end-of-acquisition record")
    barrier=next(r for r in rows if r["name"]=="barrier")
    post=[r for r in rows if r["seq"]>barrier["seq"]]
    initial=next(r for r in reversed(rows[:barrier["seq"]-1]) if r["name"]=="pods")
    pods={r["slot"]:r for r in initial["result"]}
    stored=path/"p3-wave.jsonl"
    require(stored.resolve()==stored and summary==json.loads(stored.read_text(encoding="utf-8")),
            "saved P3 result differs from replay")
    identity=summary["metrics"].get("operator_identity")
    if identity is not None:
        identities=BASE/"logs/identities.jsonl"
        require(identities.resolve()==identities,"linked identity journal")
        with identities.open(encoding="utf-8") as src:
            matches=[r for r in map(json.loads,src) if r["attempt"]==path.name]
        require([r["position"] for r in matches]==["start","end"] and
                all(r["identity"]==identity for r in matches),"operator journal mismatch")
    trace=BASE/"logs"/(path.name+"-transport.jsonl")
    require(trace.resolve()==trace,"linked transport data")
    with trace.open(encoding="utf-8") as f:
        transport=[json.loads(line) for line in f]
    seqs=[r["sequence"] for r in transport]
    require(seqs and len(set(seqs))==len(seqs) and all(0<=r["elapsed_mono_ns"] and
            r["headers_ns"]>=r["start_ns"] for r in transport),"bad operator transport events")
    maximum=max(seqs)
    absent_sequences=maximum-len(set(seqs))
    left=barrier["end"]["utc_ns"]
    right=max(r["end"]["utc_ns"] for r in post if r["name"]=="metrics")
    window=sorted([r for r in transport if left<=r["start_ns"]<=right],key=lambda r:r["start_ns"])
    for r in window:
        if "/namespaces/" in r["path"]:
            require("/namespaces/"+summary["namespace"]+"/" in r["path"],"foreign operator request")
    controls=[r for r in post if r["name"]=="pods"]
    intervals=[(b["end"]["mono_ns"]-a["end"]["mono_ns"])/NS for a,b in zip(controls,controls[1:])]
    # Gauge the cost of each operator API path without including observer HTTP calls.
    result=dict(attempt=path.name,size=summary["size"],workers=summary["workers"],
                window_ns=[left,right],operator_calls=len(window),
                missing_sequences=absent_sequences,transport_failures=sum(bool(r["failed"]) for r in window),
                response_codes=dict(collections.Counter(str(r["code"]) for r in window)),
                http_429=sum(r["code"]==429 for r in window) if not absent_sequences else None,
                operator_time_to_headers_s=sum(r["elapsed_mono_ns"] for r in window)/NS,
                pod_list_intervals_s=intervals,artifacts=[])
    for item in summary["artifacts"]:
        slot=item["slot"]
        origin=item["t0_ns"]
        # Recompute the final contiguous negative run backwards, independently of Track.
        tail=[]
        for r in reversed(controls):
            if any(p["slot"]==slot for p in r["result"]):
                break
            if tail and tail[-1]["end"]["mono_ns"]-r["end"]["mono_ns"]>GAP:
                break
            tail.append(r)
        tail.reverse()
        first=tail[0] if tail else None
        match=next((r for r in tail if r["start"]["mono_ns"]-first["end"]["mono_ns"]>=NS),None)
        require(item["api_event"]==(match["event_id"] if match else None),"independent API confirmation")
        initial_pod=pods[slot]
        require(initial_pod["uid"]==item["uid"] and initial_pod["ref"]==item["ref"],"Pod identity")
        target="/namespaces/"+summary["namespace"]+"/"
        def calls(method,route,after=origin):
            return [r for r in window if r["method"]==method and r["start_ns"]>=after and
                    r["path"].endswith(target+route)]
        patch=calls("PATCH","deployments/p3-"+slot)
        eviction=calls("POST","pods/"+initial_pod["name"]+"/eviction")
        start=(eviction or patch or [None])[0]
        updates=[] if not start else calls("PUT","artifacttrustassessments/p3-"+slot+"/status",
                                           start["headers_ns"])
        candidate=next((r for r in updates if r["code"]==200 and not r["failed"]),None)
        def describe(r):
            if r is None:
                return None
            return dict(seq=r["sequence"],code=r["code"],failed=r["failed"],
                        start_s=(r["start_ns"]-origin)/NS,headers_s=(r["headers_ns"]-origin)/NS)
        result["artifacts"].append(dict(slot=slot,uid=item["uid"],
             patch=[describe(r) for r in patch],eviction=[describe(r) for r in eviction],
             status_put_candidate=describe(candidate),checked_confirmation=item["api_event"]))
    return result
