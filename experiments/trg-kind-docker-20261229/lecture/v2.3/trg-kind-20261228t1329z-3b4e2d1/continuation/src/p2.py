"""P2 TRG. Pure plan, Kubernetes templates, target checks and bounded HTTP probes.

No Kubernetes connection. Build resources only for a separately verified test namespace.
Use python -B src/p2.py --help for the data-plane commands.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import errno
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import socket
import statistics
import sys
import threading
import time
import uuid

# QueryPerformanceCounter avoids 15.625 ms GetTickCount64 quantization on CPython 3.12.
MONO_CLOCK = time.get_clock_info("perf_counter")
mono_ns = time.perf_counter_ns
if not MONO_CLOCK.monotonic:
    MONO_CLOCK = time.get_clock_info("monotonic")
    mono_ns = time.monotonic_ns

NS = 1_000_000_000
INTERVAL = 250_000_000
TIMEOUT = 180_000_000
MAX_GAP = 500_000_000
MIN_RUN = 5
PORT = 8080
QUARANTINE = "trustgap.io/quarantined"
CAMPAIGN = "trg.io/campaign"
ATTEMPT = "trg.io/attempt"
ROLE = "trg.io/role"
STATES = {"OK", "REFUSED", "TIMEOUT", "HTTP_ERROR", "PROBE_ERROR",
          "TARGET_UNAVAILABLE", "IDENTITY_ERROR"}
LOSSES = {"REFUSED", "TIMEOUT"}
PATTERN = r"sha256:[0-9a-f]{64}"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def plan(seed=20261227, inter=True):
    """Three revocations and one unchanged control per independent block."""
    rng = random.Random(f"trg.p2.{seed}")
    layouts = ["intra", "inter"] * 5 if inter else ["intra"] * 10
    rng.shuffle(layouts)
    result = []
    for block, ctrl in enumerate(layouts, 1):
        others = (["intra", "inter"] * 2 if inter else ["intra"] * 4)
        others.remove(ctrl)
        runs = [("control", ctrl)] + [("quarantine", p) for p in others]
        rng.shuffle(runs)
        for arm, place in runs:
            result.append(dict(experiment="P2", block=block, trial=len(result)+1,
                               arm=arm, placement=place))
    return result


def digest(ref):
    require(bool(re.fullmatch(r"[a-z0-9][a-z0-9._:/-]*@" + PATTERN, ref)), "unpinned image")
    return ref.split("@")[-1]


def verify_image(ref, image_id, manifest, *, index=None, platform=("linux", "amd64", "")):
    """Input is the exact registry bytes, never reserialized JSON.
    Check imageID against the platform manifest or its config digest. An index
    ID alone cannot establish the platform. Keep CRI repoDigests for that case.
    """
    top = digest(ref)
    def hashed(buf):
        require(isinstance(buf, bytes), "need original manifest bytes")
        return "sha256:" + hashlib.sha256(buf).hexdigest()
    leaf = hashed(manifest)
    if index is not None:
        require(hashed(index) == top, "wrong OCI index digest")
        idx = json.loads(index)
        require(idx["schemaVersion"] == 2, "wrong index schema")
        match = [d for d in idx["manifests"] if tuple(
            d.get("platform", {}).get(k, "") for k in ("os","architecture","variant")) == platform]
        require(len(match) == 1 and match[0]["digest"] == leaf and
                match[0]["size"] == len(manifest), "ambiguous or wrong platform")
    else:
        require(leaf == top, "need matching index or manifest")
    doc = json.loads(manifest)
    require(doc["schemaVersion"] == 2 and isinstance(doc["layers"], list), "wrong manifest")
    config = doc["config"]["digest"]
    require(re.fullmatch(PATTERN, config), "wrong config digest")
    runtime = image_id.split("://")[-1].split("@")[-1]
    require(runtime in {leaf, config}, "imageID does not prove execution of selected platform")
    return dict(artifact_ref=ref, image_id=image_id, manifest_digest=leaf,
                index_digest=top if index is not None else None, config_digest=config)


def _name(name):
    require(re.fullmatch(r"[a-z][a-z0-9-]{0,61}[a-z0-9]", name), "unsafe name")
    return name


def _ip(ip):
    # Direct IPv4 only. Never resolve a supplied hostname or follow a redirect.
    addr = ipaddress.IPv4Address(ip)
    require(not (addr.is_multicast or addr.is_unspecified or addr.is_link_local
                 or addr.is_reserved), "unsupported IPv4 address")
    return str(addr)


def manifests(namespace, campaign, attempt, target_ref, other_ref,
              target_node, service_account, *, client_node=None, endpoints=None):
    """With endpoints=None return ConfigMap + target and witness Deployments + ATA.
    With endpoints=(target_ip, target_uid, witness_ip, witness_uid) return client only.
    All arguments must refer to the current attempt, each object is create-only.
    """
    for key in (namespace, campaign, attempt, service_account):
        _name(key)
    require(namespace.startswith("trg-") and service_account != "default" and
            len(attempt) <= 35, "need isolated test namespace, SA and short attempt ID")
    require(digest(target_ref) != digest(other_ref), "witness must have a different digest")
    labels = {CAMPAIGN: campaign, ATTEMPT: attempt, "trg.campaign/id":campaign}
    def meta(role):
        return dict(namespace=namespace, name=attempt+"-"+role, labels={**labels, ROLE:role})
    script = Path(__file__).read_text(encoding="utf-8")
    cm = dict(apiVersion="v1", kind="ConfigMap", metadata=meta("probes"),
              immutable=True, data={"p2.py": script})
    def podspec(role, node, ref, args):
        require(node and re.fullmatch(r"[a-z0-9.-]+", node), "unknown or invalid node label")
        env = [dict(name="P2_"+name, valueFrom={"fieldRef": {"fieldPath": field}})
               for name,field in (("NODE","spec.nodeName"), ("UID","metadata.uid"),
                                  ("IP","status.podIP"))]
        env += [dict(name="P2_CAMPAIGN",value=campaign), dict(name="P2_ATTEMPT",value=attempt)]
        security = dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                        capabilities={"drop":["ALL"]})
        c = dict(name=role, image=ref, imagePullPolicy="IfNotPresent", command=["python3","-I","-B","-u","/p2/p2.py"],
                 args=args, env=env, securityContext=security,
                 volumeMounts=[dict(name="probes",mountPath="/p2",readOnly=True)],
                 resources=dict(requests={"cpu":"25m","memory":"32Mi"},
                                limits={"cpu":"150m","memory":"96Mi"}))
        if role != "client":
            c["ports"] = [dict(containerPort=PORT)]
            c["readinessProbe"] = dict(httpGet=dict(path="/",port=PORT),periodSeconds=3,
                                       timeoutSeconds=1)
        return dict(automountServiceAccountToken=False, serviceAccountName=service_account,
                    enableServiceLinks=False, terminationGracePeriodSeconds=2,
                    nodeSelector={"kubernetes.io/hostname":node},
                    volumes=[dict(name="probes",configMap=dict(name=cm["metadata"]["name"]))],
                    securityContext=dict(runAsNonRoot=True,runAsUser=65532,
                                         seccompProfile=dict(type="RuntimeDefault")),
                    containers=[c])
    if endpoints is not None:
        ip1, uid1, ip2, uid2 = endpoints
        require(uid1 and uid2 and uid1 != uid2 and ip1 != ip2, "identities overlap")
        require(not (_ip(ip1).startswith("127.") or _ip(ip2).startswith("127.")), "require Pod IPs")
        client = podspec("client",client_node,other_ref,["client",ip1,uid1,ip2,uid2])
        client.update(restartPolicy="Never", activeDeadlineSeconds=200)
        return [dict(apiVersion="v1",kind="Pod",metadata=meta("client"),spec=client)]
    def server(role, ref):
        pod_labels = meta(role)["labels"]
        template = dict(metadata=dict(labels=pod_labels), spec=podspec(role,target_node,ref,["serve",role]))
        return dict(apiVersion="apps/v1",kind="Deployment",metadata=meta(role),
                    spec=dict(replicas=1,selector=dict(matchLabels=pod_labels),template=template))
    ata = dict(apiVersion="trust.trustgap.io/v1alpha1",kind="ArtifactTrustAssessment",
               metadata=meta("ata"),spec=dict(
                   artifactRef=target_ref,criticality="Medium",stalenessBudget="3s",
                   schedulingStrategy="PeriodicUniform",
                   sources=[dict(type="ControlledEvidence",degradedCeiling="15s",untrustedCeiling="1m0s")],
                   enforcementPolicy=dict(onRevoked="quarantine",onDegraded="audit",onUntrusted="audit"),
                   workload=dict(kind="Deployment",namespace=namespace,name=meta("target")["name"])))
    return [cm,server("target",target_ref),server("witness",other_ref),ata]


def _objects(listing, kind, namespace):
    # Reject truncated lists and API errors even if 'items' could be empty.
    require(listing.get("kind")==kind+"List" and listing.get("metadata",{}).get("resourceVersion")
            and not listing["metadata"].get("continue") and isinstance(listing.get("items"),list),
            "incomplete "+kind+"List")
    items = listing["items"]
    for obj in items:
        m = obj["metadata"]
        require(m["namespace"] == namespace and m.get("uid") and obj.get("kind")==kind, "wrong scope")
    return items


def _matches(obj, labels):
    return all(obj["metadata"].get("labels",{}).get(k) == v for k,v in labels.items())


def _owner(obj, kind, owner):
    refs = [r for r in obj["metadata"]["ownerReferences"] if r.get("controller")]
    require(len(refs)==1 and refs[0]["kind"] == kind and refs[0]["uid"] == owner["metadata"]["uid"]
            and refs[0]["name"] == owner["metadata"]["name"], "owner mismatch")


def inspect_snapshot(expected, target, rs, ata, pods, policies, *, active, previous=None, withdrawn=False):
    """Check successful, namespace-wide unfiltered API lists taken during an attempt.
    expected = four server/ATA objects returned by manifests(). Reject any competing
    policy (in particular a pre-existing colliding name) in the dedicated namespace.
    """
    _, wanted, witness, wanted_ata = expected
    ns = wanted["metadata"]["namespace"]
    tname = wanted["metadata"]["name"]
    base = {k:v for k,v in wanted["metadata"]["labels"].items() if k != ROLE}
    for actual, ref in ((target,wanted),(ata,wanted_ata)):
        m = actual["metadata"]
        require(actual["kind"] == ref["kind"] and m["name"] == ref["metadata"]["name"] and
                m.get("uid") and m["namespace"] == ns and not m.get("deletionTimestamp") and
                _matches(actual,ref["metadata"]["labels"]), "foreign workload")
    require(all(ata["spec"].get(k) == wanted_ata["spec"][k]
                for k in ("artifactRef","workload","enforcementPolicy","sources")), "ATA mismatch")
    require(target["spec"]["replicas"] == 1 and target["spec"]["selector"] == wanted["spec"]["selector"],
            "Deployment selector or count changed")
    target_ref = wanted_ata["spec"]["artifactRef"]
    template = target["spec"]["template"]["spec"]["containers"]
    require(len(template)==1 and template[0]["image"]==target_ref, "Deployment image mismatch")
    require(rs["kind"]=="ReplicaSet" and rs["metadata"]["namespace"]==ns and
            rs["metadata"]["uid"] and not rs["metadata"].get("deletionTimestamp"), "invalid RS")
    _owner(rs, "Deployment", target)
    live = _objects(pods,"Pod",ns)
    np = _objects(policies,"NetworkPolicy",ns)
    ids = dict(deployment_uid=target["metadata"]["uid"],rs_uid=rs["metadata"]["uid"],
               ata_uid=ata["metadata"]["uid"])
    for role in ("target","witness","client"):
        selected = [p for p in live if _matches(p,{**base,ROLE:role})]
        require(len(selected)==1, "unexpected Pod count "+role)
        pod = selected[0]
        if role=="target":
            _owner(pod,"ReplicaSet",rs)
        m,s = pod["metadata"],pod["status"]
        require(not m.get("deletionTimestamp") and s["phase"]=="Running", "inactive Pod")
        cs = s["containerStatuses"]
        cc = pod["spec"]["containers"]
        require(len(cs)==len(cc)==1 and cs[0]["name"]==cc[0]["name"]==role and
                "running" in cs[0]["state"] and not cs[0]["restartCount"] and
                cs[0]["containerID"] and cs[0]["imageID"], "container restart or mismatch")
        if previous is None:
            require(cs[0]["ready"],"not initially Ready")
        ref = target_ref if role=="target" else witness["spec"]["template"]["spec"]["containers"][0]["image"]
        require(cc[0]["image"] == ref, "wrong image")
        ids[role] = dict(uid=m["uid"],name=m.get("name"),ip=_ip(s["podIP"]),node=pod["spec"]["nodeName"],
                         container_id=cs[0]["containerID"],image_id=cs[0]["imageID"],ref=ref)
    for k in ("ip","uid","container_id"):
        require(len({ids[role][k] for role in ("target","witness","client")})==3,"duplicate "+k)
    require(ids["target"]["node"] == ids["witness"]["node"], "unequal paths")
    if previous is not None:
        require(previous["identities"] == ids, "Pod, image, node or IP changed")
    require(not (active and withdrawn), "ambiguous policy phase")
    if withdrawn:
        require(previous and previous.get("policy_uid"), "unknown prior policy")
    selected = [p["metadata"]["uid"] for p in live if _matches(p,{QUARANTINE:"true"})]
    require(selected == ([ids["target"]["uid"]] if (active or withdrawn) else []), "wrong quarantine label set")
    require(len(np)==int(active), "policy count or conflict")
    policy_id = None
    if active:
        m,s = np[0]["metadata"],np[0]["spec"]
        policy_id = m["uid"]
        require(m["name"]=="trustgap-quarantine-"+tname and not m.get("deletionTimestamp")
                and s["podSelector"]=={"matchLabels":{QUARANTINE:"true"}} and
                sorted(s["policyTypes"])==["Egress","Ingress"] and
                not s.get("ingress") and not s.get("egress"), "policy mismatch")
        if previous and previous.get("policy_uid"):
            require(previous["policy_uid"]==policy_id,"policy replaced")
    return dict(identities=ids,policy_uid=policy_id,
                placement="intra" if ids["target"]["node"]==ids["client"]["node"] else "inter")


def signed_link(ata, event, trusted_key_b64, verify_statement, *, phase, initial=None):
    """Cross-check a source GET with observed ATA status, never a version ACK.
    verify_statement must be the packaged TRG function from evidence_source.py.
    The public key must be read from the pinned test configuration, independently.
    """
    require(phase in {"before","control","quarantine"} and bool(trusted_key_b64),
            "phase or key missing")
    ref = ata["spec"]["artifactRef"]
    digest(ref)
    require(event["status"]=="OK" and event["method"]=="GET" and event["route"]=="get"
            and event["subject"]==ref and event["http_code"]==200 and event["returncode"]==0
            and not event["error"],"no successful read for this subject")
    signed = event["record"]
    require(signed["signing_key_b64"]==trusted_key_b64 and verify_statement(signed),
            "signature or pinned key")
    st = signed["statement"]
    version = st["version"]
    expected = "REVOKED" if phase=="quarantine" else "TRUSTED"
    require(st["subject"]==ref and st["status"]==expected.lower() and type(version)==int
            and version>=1,"wrong signed subject, state or version")
    status = ata["status"]
    sources = status["sourceStates"]
    require(status["observedGeneration"]==ata["metadata"]["generation"]
            and status["trustState"]==expected and len(sources)==1
            and sources[0]["type"]=="ControlledEvidence" and sources[0]["observed"] is True
            and sources[0]["state"]==expected and bool(sources[0].get("lastCheckedAt"))
            and status.get("currentEnforcementAction","")==("quarantine" if phase=="quarantine" else ""),
            "inconsistent ATA observation")
    result = dict(phase=phase,version=version,subject=ref,ata_uid=ata["metadata"]["uid"],
                  payload_sha256=signed["payload_sha256"],event_id=event["event_id"],
                  campaign=event["campaign"],attempt=event["attempt"])
    if phase!="before":
        require(initial and initial["phase"]=="before" and initial["event_id"]!=result["event_id"]
                and all(initial[k]==result[k] for k in ("subject","ata_uid","campaign","attempt")),
                "different initial population or replayed event")
        if phase=="quarantine":
            require(version==initial["version"]+1, "unexpected version change")
        else:
            require(version==initial["version"] and initial["payload_sha256"]==result["payload_sha256"],
                    "evidence changed during control")
    return result


def make_server(ip, port, uid):
    """Server response binds the observed HTTP path to the Pod UID."""
    content = (uid + "\n").encode("ascii")
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path=="/" else 404)
            self.send_header("Content-Length",str(len(content)))
            self.send_header("Connection","close")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *args):
            pass
    return ThreadingHTTPServer((ip,port), Handler)


def probe(context, seq, flow, ip, uid, *, port=PORT, timeout_ns=TIMEOUT):
    """One direct TCP connection, no redirects or retries, GET / over HTTP/1.1."""
    ip = _ip(ip)
    row = dict(**context,schema="p2/1",event_id=str(uuid.uuid4()),seq=seq,flow=flow,
               dest_ip=ip,dest_uid=uid,dest_port=port,source_port=None,http=None,
               timeout_ns=timeout_ns,mono_clock=MONO_CLOCK.implementation,monotonic_resolution_ns=math.ceil(
                   MONO_CLOCK.resolution*NS),
               utc_resolution_ns=math.ceil(time.get_clock_info("time").resolution*NS))
    row.update(start_utc_ns=time.time_ns(),start_mono_ns=mono_ns())
    cpu_start = time.thread_time_ns()
    end = row["start_mono_ns"] + timeout_ns
    def remaining():
        t = end-mono_ns()
        if t <= 0:
            raise TimeoutError()
        return t/NS
    step = "init"
    status,error,rc = "PROBE_ERROR","unknown",1
    try:
        # Keep the source port even if connect times out (e.g. Cilium drops SYN).
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            source = "127.0.0.1" if ip=="127.0.0.1" else _ip(context["source_ip"])
            sock.bind((source,0))
            row["source_port"] = sock.getsockname()[1]
            step = "connect"
            sock.settimeout(remaining())
            sock.connect((ip,port))
            step = "send"
            sock.settimeout(remaining())
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n".encode("ascii"))
            step = "headers"
            sock.settimeout(remaining())
            with http.client.HTTPResponse(sock) as resp:
                resp.begin()
                row["http"] = resp.status
                step = "body"
                sock.settimeout(remaining())
                data = resp.read(129)
                if resp.status!=200:
                    status,error,rc = "HTTP_ERROR","non_200",2
                elif data!=(uid+"\n").encode("ascii"):
                    status,error,rc = "IDENTITY_ERROR","wrong_uid",3
                else:
                    row["response_uid"] = uid
                    status,error,rc = "OK",None,0
    except ConnectionRefusedError:
        status,error,rc = "REFUSED","connect_refused",4
    except TimeoutError:
        status,error,rc = "TIMEOUT",step+"_timeout",5
    except OSError as exc:
        remote = (errno.ECONNRESET,errno.EHOSTUNREACH,errno.ENETUNREACH,errno.EPIPE)
        if exc.errno in remote:
            status,error,rc = "TARGET_UNAVAILABLE",type(exc).__name__,6
        else:
            status,error,rc = "PROBE_ERROR",type(exc).__name__,1
    except http.client.HTTPException as exc:
        status,error,rc = "HTTP_ERROR",type(exc).__name__,2
    row.update(end_mono_ns=mono_ns(),end_utc_ns=time.time_ns(),
               status=status,error=error,rc=rc,step=step,cpu_ns=time.thread_time_ns()-cpu_start)
    return row


def streams(context, targets, duration_s, *, emit, port=PORT):
    """Persistent probe process with a shared round number and independent sockets."""
    require(0 < duration_s <= 180 and targets,"invalid probe duration")
    t0 = mono_ns()
    finish = t0 + int(duration_s*NS)
    seq = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
        while t0+seq*INTERVAL < finish:
            due = t0 + seq*INTERVAL
            time.sleep(max(0,(due-mono_ns())/NS))
            pending = [pool.submit(probe,context,seq,flow,ip,uid,port=port)
                       for flow,ip,uid in targets]
            failed = False
            for f in concurrent.futures.as_completed(pending):
                row=f.result()
                row.update(scheduling_lag_ns=row["start_mono_ns"]-due)
                emit(row)
                failed |= row["status"] in {"PROBE_ERROR","IDENTITY_ERROR"}
            if failed:
                raise RuntimeError("instrument failure or changed endpoint")
            # Skip missed epochs. Holes break every streak during analysis.
            seq = max(seq+1,(mono_ns()-t0 + INTERVAL-1)//INTERVAL)


def clock_id():
    return hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()


def _environment(flow):
    return dict(campaign=os.environ["P2_CAMPAIGN"],attempt=os.environ["P2_ATTEMPT"],
                clock_id=clock_id(),node=os.environ["P2_NODE"],observer_uid=os.environ["P2_UID"],
                source_ip="127.0.0.1" if flow=="serve" else _ip(os.environ["P2_IP"]))


def _emit(row):
    print(json.dumps(row,separators=(",",":"),sort_keys=True),flush=True)


def _cli():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command",required=True)
    s = sub.add_parser("serve")
    s.add_argument("role",choices=("target","witness"))
    c = sub.add_parser("client")
    for arg in ("target_ip","target_uid","witness_ip","witness_uid"):
        c.add_argument(arg)
    sub.add_parser("templates",help="read JSON kwargs for manifests from stdin")
    sub.add_parser("analyze",help="read JSON kwargs for analyze from stdin")
    q = sub.add_parser("plan")
    q.add_argument("--seed",type=int,default=20261227)
    q.add_argument("--intra-only",action="store_true")
    args=p.parse_args()
    if args.command in {"templates","analyze"}:
        fn=manifests if args.command=="templates" else analyze
        _emit(fn(**json.load(sys.stdin)))
        return
    if args.command=="plan":
        for item in plan(args.seed, not args.intra_only):
            _emit(item)
        return
    context = _environment(args.command)
    if args.command=="serve":
        uid=context["observer_uid"]
        with make_server("0.0.0.0",PORT,uid) as server:
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            streams(context,[(args.role+"_health","127.0.0.1",uid)],180,emit=_emit)
            server.shutdown()
            thread.join(2)
    else:
        streams(context,[("target",args.target_ip,args.target_uid),
                         ("witness",args.witness_ip,args.witness_uid)],180,emit=_emit)


def _pair(value):
    require(len(value)==2 and all(type(t)==int for t in value) and value[1]>=value[0],
            "time must be a closed interval of integer ns")
    return value


def _elapsed(a,b):
    return [a[0]-b[1],a[1]-b[0]]


def _align(row, offsets, ids):
    flow=row["flow"]
    require(flow in {"target","witness","target_health","witness_health"},"bad flow")
    health = flow.endswith("_health")
    server = ids[flow.split("_")[0]]
    probe_id = server if health else ids["client"]
    require(row["observer_uid"] == probe_id["uid"] and row["node"] == probe_id["node"]
            and row["dest_uid"] == server["uid"] and row["dest_port"] == PORT
            and row["dest_ip"] == ("127.0.0.1" if health else server["ip"])
            and row["source_ip"] == ("127.0.0.1" if health else probe_id["ip"]),
            "sample outside verified scope")
    status = row["status"]
    require(row["schema"]=="p2/1" and status in STATES and
            row["rc"] == dict(OK=0,PROBE_ERROR=1,HTTP_ERROR=2,IDENTITY_ERROR=3,
                              REFUSED=4,TIMEOUT=5,TARGET_UNAVAILABLE=6)[status]
            and (row["error"] is None)==(status=="OK") and
            (status != "OK" or row["http"]==200) and row["timeout_ns"]==TIMEOUT,
            "inconsistent call result")
    require(row["seq"] >= 0 and row["event_id"] and
            (status=="PROBE_ERROR" or 0 < row["source_port"] < 65536), "bad sample id")
    a,b=_pair(offsets[row["node"]])
    resolution = row["utc_resolution_ns"]
    require(resolution >= 1 and row["monotonic_resolution_ns"] >= 1,"invalid resolution")
    a,b = a-resolution,b+resolution
    lo,hi=_pair((row["start_utc_ns"],row["end_utc_ns"]))
    first,last=_pair((row["start_mono_ns"],row["end_mono_ns"]))
    require(abs((hi-lo)-(last-first)) <= max(5_000_000, 3*row["utc_resolution_ns"]),
            "clock discontinuity")
    return dict(row,start=(lo+a,lo+b),end=(hi+a,hi+b),duration=last-first)


def _next(a,b):
    return (a["observer_uid"] == b["observer_uid"] and b["seq"]==a["seq"]+1
            and 0 < b["start_mono_ns"]-a["start_mono_ns"] <= MAX_GAP
            and b["start_mono_ns"]>=a["end_mono_ns"])


def _healthy(rows):
    return (len(rows)==MIN_RUN and all(r["status"]=="OK" for r in rows) and
            all(_next(x,y) for x,y in zip(rows,rows[1:])))


def _streak(rows, valid):
    run=[]
    for row in rows:
        if run and not _next(run[-1],row):
            run=[]
        if valid(row):
            run.append(row)
            if len(run)==MIN_RUN:
                return run
        else:
            run=[]
    return []


def _denial(r, verdicts, policy):
    """Match normalized, independently collected verdicts. Require exact attribution.
    Do not infer the policy UID from the mere existence of a NetworkPolicy.
    """
    if not policy or not policy.get("uid"):
        return None
    for v in verdicts:
        if (v.get("raw_event_id") and v["policy_uid"]==policy["uid"]
            and v["verdict"]=="DROPPED" and v["reason"]=="POLICY_DENIED"
            and v["protocol"]=="TCP" and v["direction"]=="INGRESS"
            and v["source_uid"]==r["observer_uid"]
            and all(v[k]==r[k] for k in ("source_ip","source_port","dest_ip","dest_port","dest_uid"))):
            lo,hi = _pair(v["utc_ns"])
            # Conservative temporal matching. An ambiguous timing is left unattributed.
            if _pair(policy["creation_ns"])[1] <= lo and r["start"][1] <= lo <= hi <= r["end"][0]:
                return v
    return None


def analyze(rows, *, arm, initial, offsets, t0, policy=None, verdicts=(),
            removal_ns=None, horizon_ns=60*NS, recovery_ns=15*NS):
    """Analyze a single attempt after verifying the sequence of API snapshots.
    Inputs t0, removal_ns and policy.creation_ns are closed UTC intervals in ns.
    offsets[node] brackets UTC_reference - UTC_node over this whole block.
    No attribution without independently keyed, timed policy-denial observations.
    """
    _pair(t0)
    require(arm in {"control","quarantine"} and horizon_ns >= MIN_RUN*INTERVAL,"bad arm/window")
    ids=initial["identities"]
    require(initial["policy_uid"] is None,"policy already existed")
    groups={key:[] for key in ("target","witness","target_health","witness_health")}
    events=set()
    attempts=set()
    for raw in rows:
        r=_align(raw,offsets,ids)
        require(r["event_id"] not in events,"duplicate event")
        events.add(r["event_id"])
        attempts.add((r["campaign"],r["attempt"]))
        groups[r["flow"]].append(r)
    require(len(attempts)==1,"missing or mixed attempts")
    stop=t0[0]+horizon_ns
    require(stop>t0[1],"clock uncertainty exceeds window")
    if removal_ns is not None:
        require(_pair(removal_ns)[0] >= t0[1]+horizon_ns,"premature withdrawal")
    report=dict(arm=arm,placement=initial["placement"],policy=policy,
                attempts=[list(a) for a in attempts],instrument={},pre={},coverage={},
                control_errors={},confirmation=None,attribution=None,
                first_loss=None,first_attributed_failure=None,applied_by_ns=None,
                recovery=None,status="UNKNOWN")
    post={}
    gaps=set()
    for flow,complete in groups.items():
        complete.sort(key=lambda r:r["seq"])
        require(len({r["seq"] for r in complete})==len(complete),"duplicate sequence")
        require(all(a["end_mono_ns"]<=b["start_mono_ns"] for a,b in zip(complete,complete[1:])),
                "nonchronological events")
        pre=[r for r in complete if r["end"][1] < t0[0]][-MIN_RUN:]
        after=[r for r in complete if t0[1]<r["start"][0] and r["end"][1] <= stop]
        post[flow]=after
        report["pre"][flow]=bool(_healthy(pre) and t0[1]-pre[-1]["end"][0]<=MAX_GAP)
        pairs=list(zip(after,after[1:]))
        delays=[b["start_mono_ns"]-a["start_mono_ns"] for a,b in pairs]
        fault=sum(r["status"] in {"PROBE_ERROR","IDENTITY_ERROR"} for r in after)
        missed=sum(b["seq"]-a["seq"]-1 for a,b in pairs)
        report["instrument"][flow]=dict(
            n=len(after),counts={s:sum(r["status"]==s for r in after) for s in sorted(STATES)},
            timeout_count=sum(r["status"]=="TIMEOUT" for r in after),
            total_timeout_ns=sum(r["duration"] for r in after if r["status"]=="TIMEOUT"),
            median_period_ns=statistics.median(delays) if delays else None,
            max_period_ns=max(delays,default=None),missing_rounds=missed,
            cpu_ns=sum(r.get("cpu_ns",0) for r in after),
            errors=fault,request_time_ns=sum(r["duration"] for r in after))
        report["coverage"][flow]=bool(after and after[0]["start"][1]-t0[0] <= MAX_GAP and
              stop-after[-1]["end"][0] <= MAX_GAP and not fault and
              all(_next(a,b) for a,b in pairs))
        if not report["coverage"][flow]:
            gaps.add(flow)
        if flow!="target":
            report["control_errors"][flow]=sum(r["status"]!="OK" for r in after)
    if not all(report["pre"].values()):
        report["status"]="INVALID_BASELINE"
        return report
    if not post["target"]:
        return report
    if arm=="control":
        report["status"]=("INCOMPLETE_CONTROL" if gaps else
                          "CONTROL_DISRUPTED" if policy or any(report["control_errors"].values())
                          or any(r["status"]!="OK" for r in post["target"])
                          else "CONTROL_OK")
        return report

    def summary(row):
        return dict(event_id=row["event_id"],end_utc_ns=row["end"],
                    elapsed_ns=_elapsed(row["end"],t0))

    def streak_result(run):
        return dict(first=summary(run[0]),confirmed=summary(run[-1]),
                    events=[r["event_id"] for r in run],
                    cost_ns=run[-1]["end_mono_ns"]-run[0]["start_mono_ns"])

    target=post["target"]
    # Preserve reachability even when controls or attribution are unavailable.
    lost=lambda r:r["status"] in LOSSES
    first=next((r for r in target if lost(r)),None)
    if first:
        report["first_loss"]=summary(first)
    loss_run=_streak(target,lost)
    if loss_run:
        report["confirmation"]=streak_result(loss_run)
    denials={}
    for r in target:
        v=_denial(r,verdicts,policy)
        if v:
            denials[r["event_id"]]=v
    if denials:
        require(len({v["raw_event_id"] for v in denials.values()})==len(denials),
                "same verdict reused")
        report["applied_by_ns"]=min(v["utc_ns"][1] for v in denials.values())
    if gaps:
        report["status"]="INCOMPLETE_OBSERVATION"
    elif any(report["control_errors"].values()):
        report["status"]=("TARGET_UNAVAILABLE" if report["control_errors"]["target_health"]
                          else "CONTROL_DISRUPTED")
    elif not loss_run:
        report["status"]="NO_STABLE_LOSS_BY_HORIZON"
    else:
        report["status"]="REACHABILITY_LOSS"
        valid=lambda r:lost(r) and r["event_id"] in denials
        attributable=[r for r in target if valid(r)]
        if attributable:
            report["first_attributed_failure"]=summary(attributable[0])
        confirmed=_streak(target,valid)
        if confirmed:
            report["status"]="POLICY_BLOCK_OBSERVED"
            report["attribution"]=streak_result(confirmed)
            report["attribution"]["verdicts"]=[denials[r["event_id"]]["raw_event_id"] for r in confirmed]
            report["attribution"]["first_verdict_ns"]=denials[confirmed[0]["event_id"]]["utc_ns"]
            report["attribution"]["fifth_verdict_ns"]=denials[confirmed[-1]["event_id"]]["utc_ns"]
    if removal_ns is not None:
        restored={}
        for key,complete in groups.items():
            samples=[r for r in complete if r["start"][0]>removal_ns[1]
                     and r["end"][1]<=removal_ns[0]+recovery_ns]
            ok=_streak(samples,lambda r:r["status"]=="OK")
            restored[key]=(dict(event_id=ok[-1]["event_id"],
                                elapsed_ns=_elapsed(ok[-1]["end"],removal_ns)) if ok else None)
        report["recovery"]=restored
    return report


if __name__=="__main__":
    _cli()
