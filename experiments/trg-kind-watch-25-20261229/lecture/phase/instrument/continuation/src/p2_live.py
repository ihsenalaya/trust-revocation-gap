"""One P2 trial. Only callable by the parent campaign's isolated kind runner."""
import concurrent.futures
import http.client
import json
import os
import threading
import time
import urllib.parse

from . import lab, p2, p2_evidence as ev, p2_replay as offline, p5_source
from .p2 import NS, require

from . import watch25
from .watch25 import WatchStop
now = time.time_ns
ROOT = offline.ROOT


def api_paths(ns):
    root = "/namespaces/"+ns+"/"
    return dict(ceps="/apis/cilium.io/v2"+root+"ciliumendpoints",pods="/api/v1"+root+"pods",
        ata="/apis/trust.trustgap.io/v1alpha1"+root+"artifacttrustassessments",
        deployments="/apis/apps/v1"+root+"deployments",
        replicasets="/apis/apps/v1"+root+"replicasets",
        policies="/apis/networking.k8s.io/v1"+root+"networkpolicies",
        cnp="/apis/cilium.io/v2"+root+"ciliumnetworkpolicies",
        ccnp="/apis/cilium.io/v2/ciliumclusterwidenetworkpolicies")


def get(url):
    return json.loads(lab.local("18770"+url))


def snapshot(ns, keys=offline.WATCH):
    paths = api_paths(ns)
    snap = {}
    for k in keys:
        snap[k] = get(paths[k])
        offline.items(snap,k,ns)
    return snap


def resource_watch(directory, key, ns, version, stop):
    """Restart from the last seen resourceVersion only after a normal timeout."""
    target = directory/("watch-"+key+".jsonl")
    require(not target.exists(),"watch already exists")
    seq = 0
    while True:
        # Observe one normal interval starting after stop_ns, even if stop
        # arrived while persisting the previous segment. Never retry errors.
        final_segment = stop.is_set()
        part = dict(rv=version,start_ns=now(),events=[],rc=1,seq=seq,final=final_segment,
                    signal_ns=stop.signal if final_segment else None)
        tick=time.monotonic_ns()
        conn = http.client.HTTPConnection("127.0.0.1",18770,timeout=8)
        try:
            query = urllib.parse.urlencode(dict(watch="true",resourceVersion=version,
                                                 timeoutSeconds=4,allowWatchBookmarks="true"))
            conn.request("GET",api_paths(ns)[key]+"?"+query)
            with conn.getresponse() as response:
                require(response.status==200,"watch rejected")
                for line in response:
                    require(line.endswith(b"\n"),"truncated stream")
                    event = json.loads(line)
                    part["events"].append(event)
                    require(event["type"]!="ERROR","watch interrupted")
                    version = event["object"]["metadata"]["resourceVersion"]
                    require(type(version) is str and version,"empty version")
            elapsed=time.monotonic_ns()-tick
            require(4*NS<=elapsed<=12*NS,"abnormal watch duration")
            part["rc"] = 0
        except Exception as exc:
            part["error"] = type(exc).__name__
        finally:
            conn.close()
            part["end_ns"] = now()
            part["duration_ns"] = time.monotonic_ns()-tick
            lab.write(target,part)
            seq+=1
        if part["rc"] or final_segment:
            return


def agent_on_target():
    pods = get("/api/v1/namespaces/kube-system/pods")["items"]
    selected = []
    operators = []
    for pod in pods:
        m = pod["metadata"]
        for c in pod["spec"]["containers"]:
            if c["name"] not in ("cilium-agent","cilium-operator"):
                continue
            [status] = [s for s in pod["status"]["containerStatuses"] if s["name"]==c["name"]]
            require(status["ready"] and "running" in status["state"] and
                    not m.get("deletionTimestamp"), "Cilium not ready")
            item = dict(name=m["name"],uid=m["uid"],node=pod["spec"]["nodeName"],
                        image=c["image"],image_id=status["imageID"],container_id=status["containerID"])
            if c["name"]=="cilium-agent":
                require(c["image"]==ev.AGENT, "unpinned Cilium agent")
                selected.append(item)
            else:
                require(c["image"]==ev.OPERATOR, "unpinned Cilium operator")
                operators.append(item)
    require(len(selected)==3 and len(operators)==1 and
            {i["node"] for i in selected} == {lab.NAME+"-"+k for k in ("control-plane","worker","worker2")},
            "wrong Cilium population")
    [local] = [a for a in selected if a["node"]==lab.NAME+"-worker"]
    return dict(local=local,agents=sorted(selected,key=lambda p:p["name"]),operator=operators[0])


def observe(directory, meta, initial, stop):
    """Only read the target agent. Save original Hubble objects for the scoped Pod pair."""
    ns = meta["namespace"]
    target, client = (initial["identities"][k]["name"] for k in ("target","client"))
    agent = meta["cilium"]["local"]["name"]
    base = ["-n","kube-system","exec",agent,"-c","cilium-agent","--"]
    hubble = ["hubble","observe","--from-pod",ns+"/"+client,"--to-pod",ns+"/"+target,
              "--protocol","tcp","--last","4095","-o","jsonpb"]
    seen = set()
    while True:
        sample = dict(start_ns=now(),agent=meta["cilium"]["local"]["uid"],errors=[],flows=[])
        try:
            cep = get("/apis/cilium.io/v2/namespaces/"+ns+"/ciliumendpoints/"+target)
            sample["cep"] = cep
            sample["client_cep"] = get(api_paths(ns)["ceps"]+"/"+client)
            sample["client_pod"] = get(api_paths(ns)["pods"]+"/"+client)
            sample["pod"] = get(api_paths(ns)["pods"]+"/"+target)
            sample["node_ip"] = sample["pod"]["status"]["hostIP"]
            sample["policy_list"] = get(api_paths(ns)["policies"])
            eid = int(cep["status"]["id"])
            require(eid>0,"invalid endpoint")
            sample["repository"] = json.loads(lab.k(*base,"cilium-dbg","policy","get","-o","json"))
            sample["endpoint"] = json.loads(lab.k(*base,"cilium-dbg","endpoint","get",str(eid),"-o","json"))
        except Exception as exc:
            sample["errors"].append("cilium:"+type(exc).__name__)
        sample["end_ns"] = now()
        try:
            lines = lab.k(*base,*hubble).splitlines()
            for line in lines:
                raw = json.loads(line)
                digest = ev.hashed(raw)
                if digest not in seen:
                    sample["flows"].append(raw)
                    seen.add(digest)
        except Exception as exc:
            sample["errors"].append("hubble:"+type(exc).__name__)
        sample["hubble_end_ns"] = now()
        lab.write(directory/"cilium.jsonl",sample)
        if stop.is_set():
            return
        if stop.wait(7):
            # Flush the last target packets before the trial namespace is removed.
            continue


def logs(ns, ids):
    def read(name):
        pod = ids[name]["name"]
        data = lab.local("18770"+api_paths(ns)["pods"]+"/"+pod+"/log?container="+name)
        return [json.loads(line) for line in data.splitlines()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        return dict(zip(offline.ROLES,pool.map(read,offline.ROLES)))


def wait_ready(ns, roles, deadline, trusted=False):
    while time.monotonic()<deadline:
        snap = snapshot(ns,["pods","ata"] if trusted else ["pods"])
        pods = offline.by_role(snap,"pods",ns)
        if roles==set(pods) and all(any(c.get("ready") for c in p["status"].get("containerStatuses",[]))
                for p in pods.values()):
            if not trusted or (len(snap["ata"]["items"])==1 and
                    snap["ata"]["items"][0].get("status",{}).get("trustState")=="TRUSTED"):
                return pods
        time.sleep(.25)
    raise RuntimeError("pod readiness deadline")


def create(item):
    result = json.loads(lab.k("create","-f","-","-o","json",body=item))
    require(result["metadata"]["uid"] and result["kind"]==item["kind"] and
            result["metadata"]["name"] == item["metadata"]["name"] and
            result["metadata"]["namespace"]==item["metadata"]["namespace"], "creation mismatch")
    if item["kind"]=="ConfigMap":
        require(result["data"]==item["data"] and result["immutable"],"config drift")
    return result["metadata"]["uid"]


def provision(meta, params):
    ns = meta["namespace"]
    cm = dict(apiVersion="v1",kind="ConfigMap",immutable=True,
              metadata=dict(name="trustgap-controlled-evidence",namespace=ns,
                            labels={lab.L:meta["campaign"]}),
              data=dict(baseURL="http://127.0.0.1:18773",trustedPublicKeyB64=meta["key"]))
    code,dep,witness,ata = p2.manifests(**params)
    uids = {}
    for item in (cm,code,dep,witness):
        uids[item["metadata"]["name"]] = create(item)
    servers = wait_ready(ns,{"target","witness"},time.monotonic()+80)
    endpoints = [entry for k in ("target","witness") for entry in
                 (servers[k]["status"]["podIP"],servers[k]["metadata"]["uid"])]
    node = params["target_node"]+("2" if meta["trial"]["placement"]=="inter" else "")
    [client] = p2.manifests(**params,client_node=node,endpoints=endpoints)
    for item in (client,ata):
        uids[item["metadata"]["name"]] = create(item)
    wait_ready(ns,set(offline.ROLES),time.monotonic()+45,trusted=True)
    before = snapshot(ns)
    for k in ("deployments","ata","pods"):
        for o in before[k]["items"]:
            name = o["metadata"]["name"]
            if k!="pods" or offline.role(o)=="client":
                require(o["metadata"]["uid"]==uids[name],"object replaced at creation")
    meta["created"] = uids
    return before


def withdraw(meta, active, t0, after_ns):
    """Refuse a namesake, an uncertain creator, a foreign namespace or a replacement."""
    ns = meta["namespace"]
    require(now()>=after_ns>=t0[1]+60*NS and active["metadata"]["namespace"]==ns,
            "early or foreign withdrawal")
    owner = get("/api/v1/namespaces/"+ns)["metadata"]
    require(owner["uid"]==meta["namespace_uid"] and owner["labels"][lab.L]==lab.C, "namespace changed")
    offline.origin(offline.records(ROOT/"logs"/(meta["attempt"]+"-transport.jsonl")),meta,active,t0)
    url = api_paths(ns)["policies"]+"/"+active["metadata"]["name"]
    actual = get(url)
    uid = active["metadata"]["uid"]
    require(actual["metadata"]["uid"]==uid and actual["spec"]==active["spec"]
            and not actual["metadata"].get("deletionTimestamp"), "policy changed")
    option = dict(apiVersion="v1",kind="DeleteOptions",
                  preconditions=dict(uid=uid,resourceVersion=actual["metadata"]["resourceVersion"]))
    start_ns = now()
    response = json.loads(lab.k("delete","--raw",url,"-f","-",body=option))
    end_ns = now()
    require((response.get("kind")=="Status" and response["status"]=="Success") or
            (response.get("kind")=="NetworkPolicy" and response["metadata"]["uid"]==uid),
            "deletion not acknowledged")
    require(not snapshot(ns,["policies"])["policies"]["items"], "policy remains")
    return dict(uid=uid,request=option,response=response,start_ns=start_ns,end_ns=end_ns)


def wait_elapsed(start_ns, length):
    require(0 <= now()-start_ns < 15*NS,"invalid time anchor")
    deadline = time.monotonic_ns()+length-(now()-start_ns)
    while True:
        remaining = max(deadline-time.monotonic_ns(),start_ns+length-now())
        if remaining<=0:
            return
        time.sleep(min(remaining/NS,1))


def trigger(srv, meta, initial, params):
    ns = meta["namespace"]
    limit = time.monotonic()+12
    while True:
        require(time.monotonic()<limit,"initial five probes absent")
        rows = [r for seq in logs(ns,initial["identities"]).values() for r in seq]
        if rows and offline.baseline(rows,meta,initial,now()):
            break
        time.sleep(.2)
    if meta["trial"]["arm"]=="control":
        event = now()
        return [event,event]
    lab.local("18773/admin/revoke/"+urllib.parse.quote(params["target_ref"],safe=""),data=b"{}")
    for _ in range(100):
        with srv.journal.lock:
            posts = [a for a in srv.journal.records if a["route"]=="revoke"]
        if posts:
            [post] = posts
            require(post["status"]=="OK", "revocation response")
            return [post["start"]["utc_ns"],post["end"]["utc_ns"]]
        time.sleep(.01)
    raise RuntimeError("missing source journal")


def collect(directory, meta, srv):
    ns = meta["namespace"]
    params = offline.prepare(meta)
    owner = get("/api/v1/namespaces/"+ns)["metadata"]
    require(owner["labels"][lab.L]==lab.C and owner["labels"]["trg.campaign/attempt"]==ns[4:],
            "foreign namespace")
    meta["namespace_uid"] = owner["uid"]
    meta["key"] = srv.RequestHandlerClass.store.public_key_b64
    meta["cilium"] = agent_on_target()
    empty = snapshot(ns)
    require(not any(v["items"] for v in empty.values()), "nonempty namespace or competing policy")
    before = provision(meta,params)
    initial = offline.inspect(meta,before)
    require(not initial["policy_uid"],"existing policy")
    meta["target_name"] = initial["identities"]["target"]["name"]
    with srv.journal.lock:
        first = list(srv.journal.records)
    offline.link(before["ata"]["items"][0],first,meta["key"],"before")
    ceps = get(api_paths(ns)["ceps"])
    limit = time.monotonic()+15
    while len(ceps["items"])!=3 or not all(o.get("status",{}).get("state")=="ready" for o in ceps["items"]):
        require(time.monotonic()<limit,"CEP baseline not ready")
        time.sleep(.25)
        ceps=get(api_paths(ns)["ceps"])
    data = dict(meta=meta,empty=empty,before=before,deletion=None,cep_before=ceps)
    lab.write(directory/"checkpoints.jsonl",dict(stage="initial",data=data))
    stop = WatchStop()
    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as pool:
        jobs = [pool.submit(resource_watch,directory,k,ns,(empty if k in ("cnp","ccnp","policies") else before)[k]["metadata"]["resourceVersion"],stop)
                for k in offline.WATCH]
        jobs.append(pool.submit(resource_watch,directory,"ceps",ns,ceps["metadata"]["resourceVersion"],stop))
        jobs.append(pool.submit(observe,directory,meta,initial,stop))
        try:
            t0 = data["t0"] = trigger(srv,meta,initial,params)
            lab.write(directory/"checkpoints.jsonl",dict(stage="trigger",t0=t0))
            wait_elapsed(t0[1],60*NS)
            after = data["after"] = snapshot(ns)
            data["after_ns"] = now()
            lab.write(directory/"checkpoints.jsonl",dict(stage="after",snapshot=after,utc_ns=data["after_ns"]))
            data["final"] = after
            if after["policies"]["items"] and meta["trial"]["arm"]=="quarantine":
                try:
                    offline.inspect(meta,after,initial)
                    [active] = after["policies"]["items"]
                    deletion = data["deletion"] = withdraw(meta,active,t0,data["after_ns"])
                except (KeyError,ValueError,RuntimeError,OSError) as exc:
                    data["withdrawal_error"] = type(exc).__name__
                else:
                    lab.write(directory/"checkpoints.jsonl",dict(stage="withdrawn",deletion=deletion))
                    wait_elapsed(deletion["end_ns"],15*NS)
                    data["final"] = snapshot(ns)
            data["cep_final"]=get(api_paths(ns)["ceps"])
        finally:
            stop.set()
            data["stop_ns"]=stop.boundary
            data["signal_ns"]=stop.signal
            lab.write(directory/"checkpoints.jsonl",dict(stage="stop",stop_ns=stop.boundary,signal_ns=stop.signal))
            for role,rows in logs(ns,initial["identities"]).items():
                with (directory/(role+".jsonl")).open("x") as f:
                    for row in rows:
                        f.write(json.dumps(row,separators=(",",":"))+"\n")
                    f.flush()
                    os.fsync(f.fileno())
        data["watch_join_ns"]=watch25.finish(jobs,stop)
    watch25.durable_directory(directory)
    data["watch_proof"]=watch25.prove(directory,data)
    lab.write(directory/"checkpoints.jsonl",dict(stage="joined",join=data["watch_join_ns"],watch=data["watch_proof"]))
    data["agent_final"] = agent_on_target()
    data["operator_end"] = lab.operator_identity()
    lab.write(directory/"p2.json",data)
    watch25.durable_directory(directory)


def run(*,trial,campaign,attempt,namespace,kubeconfig,context,pilot):
    require(os.getenv("TRG_LANE")=="p2" and campaign==lab.C==offline.CAMPAIGN and
            lab.NAME==offline.NAME and context==lab.CTX=="kind-"+offline.NAME and
            kubeconfig==str(lab.KCFG) and lab.ROOT==ROOT, "P2 lane required")
    from .gate24 import admitted
    admitted()
    slot = offline.check_plan(trial)
    require((not pilot or slot["trial"] in (1,4)) and
            attempt.startswith(("pilot-" if pilot else "main-")+trial["id"]+"-"), "wrong stage")
    offline.require_admission("pilot" if pilot else "main", trial, current_attempt=attempt)
    scope = "pilots" if pilot else "raw"
    directory = ROOT/scope/p5_source.checked_id(attempt)
    require(directory==directory.resolve(), "linked path")
    meta = dict(version="2.5-kind",phase=ROOT.parent.parent.name,trial=trial,campaign=campaign,attempt=attempt,namespace=namespace,pilot=pilot,
        operator=lab.operator_identity(),clock_id=p2.clock_id(),epoch=p5_source.stamp())
    offline.prepare(meta)
    directory.mkdir(mode=0o700,exist_ok=False)
    with p5_source.make_server(scope,campaign,attempt,port=18773,embedded=True,target="kind-wsl") as srv:
        thread = threading.Thread(target=srv.serve_forever,daemon=True)
        thread.start()
        try:
            collect(directory,meta,srv)
        finally:
            srv.shutdown()
            thread.join(5)
        require(not srv.journal.failed.is_set() and not thread.is_alive(),"source journal")
    return offline.replay(directory)
