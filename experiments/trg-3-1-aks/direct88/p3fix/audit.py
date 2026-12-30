"""Independent, read-only AKS P3 audit. No dependency on wave or evaluate.

read(replica, relative) must return bytes from a distinct authenticated store
for replica 0 or 1. Paths start at d88p3fix/. validate_backup never authorizes
a result or a retry. audit additionally replays all observation streams.
Errors are short codes. No raw image, name, URL or UID goes to stdout.
"""
import base64, calendar, collections, datetime, hashlib, json, math, re, statistics, zlib
from pathlib import Path

S=10**9
GAP=750000000
BINARY="8bf47753d8767cf04668e5db51185c50b91c35493a2704e80536d8bbc9314735"
IMAGE="sha256:5509a37fa3b1134e1501e0408f815bcb0a3f02df837eeba968fbbedebe2aec37"
CAP=5<<20
A="artifacttrustassessments"
D="deployments"
H=(5,10,30,60)
ORDER="40-1 80-2 10-1 20-2 10-2 10-8 80-8 40-4 40-2 10-4 20-1 40-8 80-4 20-8 80-1 20-4 80-1 10-2 20-4 80-2 20-1 10-1 20-8 10-4 20-2 80-8 40-8 40-4 80-4 40-2 40-1 10-8".split()
IMAGE_PINS={
 10:"2322c548b63b8ffba41a18f2e4618d305b87579923b084433b40b67d0bab7357",
 20:"66704014871832d7a16c3f400deeb2cf75ca075cfbca038f227019f1098f2e66",
 40:"666d5b288571f31df2f41879911955286c8b8482bf5040eec788f4a0860ddb69",
 80:"cc0cc6ba653c9ef2b4c1e54c04d9b63812f22d7890062d333e175c78bd9838b1",
}
HEX=re.compile("[a-f0-9]{64}")

class Reject(ValueError):pass

def check(ok,code):
    if not ok:raise Reject(code)

def sha(b):return hashlib.sha256(b).hexdigest()
def pack(x):return json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":")).encode()
def unique(seq):
    o=dict(seq)
    check(len(seq)==len(o),"duplicate_key")
    return o

def reject_float(x):
    raise Reject("nonfinite")

def decode(b):
    return json.loads(b,object_pairs_hook=unique,parse_constant=reject_float)

def b64(s):
    v=base64.b64decode(s,validate=True)
    check(base64.b64encode(v).decode()==s,"base64")
    return v

def utc(t):
    x=datetime.datetime.fromisoformat(t.replace("Z","+00:00"))
    check(x.utcoffset()==datetime.timedelta(),"time_zone")
    return calendar.timegm(x.utctimetuple())*S+x.microsecond*1000

def tag(rank,attempt):
    check(type(rank)==int and type(attempt)==int and 1<=rank<=32 and 1<=attempt<=3,"scope")
    return f"d88p3fix/r{rank:02d}/"+(f"a{attempt:02d}/" if attempt>1 else "")

def copies(read,prefix,file):
    a=read(0,prefix+file)
    b=read(1,prefix+file)
    check(type(a)==type(b)==bytes and 0<len(a)<=CAP and a==b,"copies")
    return a

def unpack(data):
    dec=zlib.decompressobj(31)
    raw=dec.decompress(data,256<<20)
    check(dec.eof and not dec.unconsumed_tail and not dec.unused_data,"gzip_extent")
    obj=decode(raw)
    check(isinstance(obj,dict) and pack(obj)==raw,"archive_container")
    return {k:b64(v) for k,v in obj.items()}

def _backup(read,rank,attempt,expected):
    prefix=tag(rank,attempt)
    def take(name):return copies(read,prefix,name)
    body=take("result.json")
    result=decode(body)
    check(body==pack(result) and (expected is None or sha(body)==expected),"result_pin")
    op_raw=take("opening.json")
    op=decode(op_raw)
    spec=take("plan.json")
    plan=decode(spec)
    raw_cleanup=take("cleanup.json")
    cleanup=decode(raw_cleanup)
    check(op["pins"].get("operator")==BINARY,"operator_pin")
    check(pack(op)==op_raw and pack(plan)==spec and pack(cleanup)==raw_cleanup,"receipt_encoding")
    check(result["opening_sha256"]==plan["opening_sha256"]==sha(op_raw) and
          result["plan_sha256"]==sha(spec) and result["started"]==op["started"] and
          cleanup["result_sha256"]==sha(body) and cleanup["rank"]==rank and
          type(cleanup["complete"])==bool and plan["pins"]==op["pins"],"links")
    cell=ORDER[rank-1]
    ident=f"p3-{(rank-1)//16+1:02d}-{cell}"
    pop,workers=map(int,cell.split("-"))
    for d,kind in ((op,"opening"),(result,"result")):
        check(d["schema"]=="trg.aks.d88p3fix."+kind+"/1" and d["id"]==ident and d["rank"]==rank and
              d["attempt"]==attempt and d["previous_sha256"]==op["previous_sha256"] and
              d["incident"]==op["incident"],"identity")
    check((not op["previous_sha256"] if rank==1 else HEX.fullmatch(op["previous_sha256"])) and
          (not op["incident"] if attempt==1 else HEX.fullmatch(op["incident"])),"predecessor")
    check(plan["rank"]==rank and plan["lineage"]["id"]==ident and result["size"]==pop and
          result["workers"]==workers,"position")
    check(type(result["measurement_started"])==type(result["complete"])==bool and
          ((result["outcome"]=="invalid" and not result["complete"] and result.get("error")) or
           (result["outcome"] in ("ok","censored") and result["complete"] and
            result["measurement_started"] and "analysis" in result and "error" not in result)),"disposition")
    entries=result["parts"]
    check(1<=len(entries)<=24,"part_count")
    compressed=bytearray()
    for i,desc in enumerate(entries):
        name=f"archive.{i:03d}.gz"
        check(desc["name"]==name,"index")
        chunk=take(name)
        check(len(chunk)==desc["bytes"] and sha(chunk)==desc["sha256"] and
              (len(chunk)==CAP or i==len(entries)-1),"part_pin")
        compressed.extend(chunk)
    check(sha(compressed)==result["archive_sha256"],"archive_pin")
    files=unpack(compressed)
    src=f"raw/pf-{rank:02d}/source/"
    allowed={"samples.jsonl","identity.jsonl","multi.json","operator.jsonl","clock.json",
             "status.jsonl","transport.jsonl","collector.jsonl","plan.json",
             src+"public.raw",src+"access.jsonl",src+"evidence_log.jsonl"}
    check(set(files)<=allowed and files["plan.json"]==spec and "clock.json" in files,"file_scope")
    clock=decode(files["clock.json"])
    check(clock["count"]==len(clock["samples"])==result["clock_count"] and
          clock["span_ns"]==result["span_ns"],"clock_receipt")
    # An interrupted sample line is possible for an invalid acquisition. Never
    # infer that absence of a parsed event proves no measurement took place.
    possible=any(b'"kind":"'+k+b'"' in files.get("samples.jsonl",b"") for k in (b"barrier",b"revoke"))
    possible=possible or b'"revoked"' in files.get(src+"evidence_log.jsonl",b"")
    check(not possible or result["measurement_started"],"undeclared_stimulus")
    receipt=dict(rank=rank,attempt=attempt,id=ident,size=pop,workers=workers,
          verified_backup=True,scientific_replay=False,producer_outcome=result["outcome"],
          result_sha256=sha(body),opening_sha256=sha(op_raw),plan_sha256=sha(spec),
          archive_sha256=sha(compressed),archive_bytes=len(compressed),parts=len(entries),
          files=len(files),cleanup_sha256=sha(raw_cleanup),cleanup_reported=cleanup["complete"],
          clock_count=clock["count"],measurement_started=result["measurement_started"],
          previous_sha256=op["previous_sha256"],incident_sha256=op["incident"])
    return receipt,op,plan,result,cleanup,files,clock

def validate_backup(read,rank,attempt=1,expected=None):
    """Double presence, pins, scope and links, including invalid attempts only as archives."""
    try:return _backup(read,rank,attempt,expected)[0]
    except Reject:raise
    except Exception:raise Reject("incomplete_or_malformed_backup") from None

def clock_check(clock,opening):
    ticks=clock["samples"]
    check(clock["pre_count"]==481 and clock["period_ns"]==S//4 and clock["threshold_ns"]==5000000 and
          len(ticks)>=481 and not clock["error"] and clock["identity"]==opening["identity"],"clock")
    for i,(l,t,r) in enumerate(ticks):
        check(all(type(v)==int and v>0 for v in (l,t,r)) and r>=l and r>=ticks[0][0]+i*S//4 and
              (i==0 or 200000000<=l-ticks[i-1][0]<=300000000),"clock_cadence")
    span=max(t-a for a,t,b in ticks)-min(t-b for a,t,b in ticks)
    check(span==clock["span_ns"]<=5000000,"clock_range")
    return ticks[480][0],ticks[-1][0]

def verify_signature(key,signature,payload):
    # Same supported backends as hc/independent.py, never a partial success.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        import shutil,subprocess,tempfile
        tool=shutil.which("openssl")
        check(tool and subprocess.check_output([tool,"version"],timeout=4).startswith(b"OpenSSL 3."),"ed25519_backend")
        with tempfile.TemporaryDirectory() as td:
            Path(td,"k").write_bytes(bytes.fromhex("302a300506032b6570032100")+key)
            Path(td,"s").write_bytes(signature)
            Path(td,"p").write_bytes(payload)
            proc=subprocess.run([tool,"pkeyutl","-verify","-rawin","-pubin","-keyform","DER",
                        "-inkey","k","-sigfile","s","-in","p"],cwd=td,timeout=4,capture_output=True)
            check(proc.returncode==0,"signature")
        return
    try:Ed25519PublicKey.from_public_bytes(key).verify(signature,payload)
    except Exception:raise Reject("signature") from None

def signed_records(files,prefix,subjects):
    key=files[prefix+"public.raw"]
    check(len(key)==32,"public_key")
    records={}
    versions=collections.Counter()
    denied=set()
    for r in lines(files,prefix+"evidence_log.jsonl"):
        statement=r["statement"]
        ref=statement["subject"]
        version=statement["version"]
        state=statement["status"]
        check(ref in subjects and ref not in denied and type(version)==int and version==versions[ref]+1 and
              state in ("trusted","revoked") and (state=="trusted" or version>=2),"issuance_order")
        if state=="revoked":denied.add(ref)
        check(version==1 or utc(records[ref,version-1]["statement"]["issued_at"])<utc(statement["issued_at"]),"issuance_time")
        payload=b64(r["payload_b64"])
        check(b64(r["signing_key_b64"])==key and payload==pack(statement) and sha(payload)==r["payload_sha256"],"claim")
        verify_signature(key,b64(r["signature_b64"]),payload)
        records[ref,version]=r
        versions[ref]=version
    check(denied==set(subjects),"issuance_coverage")
    return records

def lines(files,name):
    b=files[name]
    check(b and b.endswith(b"\n"),"journal_boundary")
    return [decode(line) for line in b.splitlines()]

def verify_plan(doc,rank,workers,size):
    q=doc["lineage"]
    p=doc["fleet"]
    t=q["stimulus"]
    check(q["version_source"]=="1.0" and q["version"]=="AKS-3.1-multi" and q["series_position"]==rank and
          q["serie"]=="p3" and q["stimulus_sha256"]==sha(json.dumps(t,ensure_ascii=False,sort_keys=True,allow_nan=False,separators=(",",":")).encode()) and t["id"]==q["id"] and
          t["size"]==size and t["workers"]==workers and t["block"]==1+(rank-1)//16 and
          q["primary_sha256"]=="40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52","lineage")
    check(doc["horizons"]==list(H) and doc["poll_ms"]==250 and doc["gap_ns"]==GAP and
          doc["source_renewal_seconds"]==4 and doc["node_kubelet_stats"]=="not_authorized","timing")
    check(p["version"]==1 and p["mode"]=="native" and p["strategy"]=="PeriodicUniform" and
          p["action"]=="evict" and p["tauSeconds"]==3 and p["budgetPerMinute"]==0 and
          p["kubeQPS"]==40 and p["kubeBurst"]==60,"fleet")
    check(len(p["targets"])==len(doc["images"])==size and sha(pack(doc["images"]))==IMAGE_PINS[size],"inventory")
    nodes=sorted(set(doc["placements"].values()))
    check(len(nodes)==2 and len(doc["placements"])==size,"placement")
    refs={}
    for i,x in enumerate(p["targets"]):
        n=f"pf-{rank:02d}-{i:02d}"
        ref=x["image"]
        check(x["workload"]==x["assessment"]==n and x["namespace"]=="trg31-hc-a" and
              x["criticality"]=="Medium" and x["degradedSeconds"]==15 and x["untrustedSeconds"]==60 and
              doc["placements"][n]==nodes[(i+t["block"]-1)%2] and
              re.fullmatch(r"[a-z0-9]{5,50}\.azurecr\.io/trg/p5@"+doc["images"][i][0],ref),"target")
        refs[ref]=n
    return refs

def index(rows,key):
    result={x[key]:x for x in rows}
    check(len(result)==len(rows),"duplicate_event")
    return result

def source_times(files,rank,refs,requests,marker,gets):
    src=f"raw/pf-{rank:02d}/source/"
    records=signed_records(files,src,refs)
    def valid_record(body):
        st=body["statement"]
        ref=st["subject"]
        check({k:v for k,v in body.items() if k!="server_committed_at"}==records[ref,st["version"]],"source_mismatch")
        check(utc(body["server_committed_at"])>=utc(st["issued_at"]),"commit_order")
        return ref,st["status"]
    times={}
    post={}
    for x in requests:
        body=x["data"]["signed"]
        ref,state=valid_record(body)
        issue=utc(body["statement"]["issued_at"])
        n=refs[ref]
        check(n not in times and n==x["data"]["name"] and state=="revoked" and
              marker<=x["start"][0] and x["start"][1]-1000<=issue and
              utc(body["server_committed_at"])<=x["end"][1]+1000,"trigger")
        times[n]=issue
        post[n]=body
    check(set(times)==set(refs.values()),"target_count")
    trusted=set()
    seen=set()
    reads=collections.defaultdict(list)
    ids=set()
    for i,x in enumerate(lines(files,src+"access.jsonl"),1):
        check(x["seq"]==i and x["event_id"] not in ids and x["target"]=="aks" and
              x["attempt"]==f"pf-{rank:02d}" and x["campaign"]=="trg31-d88p3fix" and
              x["status"]=="OK" and x["returncode"]==0 and x["http_code"]==200 and
              x["start"]["mono_ns"]<=x["end"]["mono_ns"],"source_event")
        ids.add(x["event_id"])
        ref,state=valid_record(x["record"])
        n=refs[ref]
        check(x["subject"]==ref,"subject")
        if x["route"]=="get":
            check(x["method"]=="GET" and gets.pop(x["request_id"])==ref,"source_dispatch")
            if state=="revoked":reads[n].append(x["end"]["utc_ns"])
            elif x["end"]["mono_ns"]<=marker:trusted.add(n)
        else:
            check(x["method"]=="POST" and x["route"]=="revoke" and x["record"]==post[n] and n not in seen,"post")
            seen.add(n)
    check(seen==trusted==set(times) and not gets,"source_coverage")
    return times,reads,len(records)

def operator(files,refs,workers,doc,marker,last,registered):
    history=lines(files,"operator.jsonl")
    check(files["multi.json"]==pack(doc["fleet"]),"operator_plan")
    groups=collections.defaultdict(list)
    for r in history:groups[r["event"]].append(r)
    starts=groups["trg31_multi_start"]
    check(len(starts)==1,"start_count")
    start=starts[0]
    check(start["targets"]==len(refs) and start["action"]=="evict" and start["backend"]=="B" and
          start["mode"]=="native" and start["budget_per_minute"]==0 and start["strategy"]=="PeriodicUniform" and
          start["concurrency"]==workers and start["plan_sha256"]==sha(files["multi.json"]),"operator_start")
    dispatch=index(groups["trg31_multi_dispatch"],"request_id")
    ends=index(groups["trg31_multi_end"],"request_id")
    check(dispatch and dispatch.keys()==ends.keys(),"dispatch_coverage")
    waits=[]
    for req,row in dispatch.items():
        end=ends[req]
        check(row["session"]==end["session"]==start["session"] and 0<=row["slot"]==end["slot"]<len(refs)
              and 1<=row["inflight"]<=workers and row["wait_ns"]>=0 and end["duration_ns"]>=0,"dispatch")
        if marker<=row["clock"]["lo_ns"]<=last:waits.append(row["wait_ns"])
    renew=index(groups["trg31_multi_renew"],"request_id")
    check(len(renew)==len(refs) and not (set(renew)&set(dispatch)),"renew_request")
    dispatches={**dispatch,**renew}
    calls=index(groups["trg31_multi_source"],"collector_id")
    gets={}
    for alias,r in calls.items():
        check(alias and dispatches[r["request_id"]]["slot"]==r["slot"],"call_slot")
        if r["code"]==200 and r["transport_ok"]:
            gets[alias]=doc["fleet"]["targets"][r["slot"]]["image"]
    initial=set()
    denied=set()
    decisions=groups["trg31_decision"]
    for row in decisions:
        n=refs[row["image"]]
        check(row["backend"]=="B" and row["assessmentUID"]==registered[A,n] and
              row["workloadUID"]==registered[D,n] and row["mono_before_ns"]<=row["mono_after_ns"],"decision_binding")
        if row["state"]=="TRUSTED":
            check(n not in denied,"returned_to_trust")
            initial.add(n)
        elif row["state"]=="REVOKED":
            check(row["mono_before_ns"]>=marker and n in initial,"revocation_order")
            denied.add(n)
        else:raise Reject("secondary_decision")
    check(initial==set(refs.values()),"trust_coverage")
    metrics=dict(queue_median_ns=statistics.median(waits) if waits else None,
                 queue_max_ns=max(waits,default=None),dispatches=len(dispatch),source_requests=len(calls),
                 outcomes=dict(collections.Counter(x["result"] for x in ends.values())),
                 no_secondary_decision=True,decision_count=len(decisions))
    return metrics,gets,denied

def good(x,want):
    states=x["source"]
    if x["state"]!=want or x["observed"]!=1 or len(states)!=1:return False
    src=states[0]
    return (src["type"]=="ControlledEvidence" and src["observed"] is True and src["state"]==want and
            bool(src["lastCheckedAt"]) and bool(src["evidenceTimestamp"]) and
            (not x["action"] if want=="TRUSTED" else x["action"]=="evict"))

def backward(samples,n,kind,accept):
    # First observation in the final, uninterrupted valid suffix.
    point=None
    for row in reversed(samples):
        if row["kind"]==kind:
            if not accept(row["data"]["items"][n]):break
            point=row["end"][1]
    return point

def absence(rows,n,uid):
    # Count transient changes for disclosure, then recover the terminal run
    # backwards rather than trusting the forward counter used at acquisition.
    previous=None
    gap=recurrence=0
    absent=False
    first=None
    changed=set()
    negatives=[]
    for r in rows:
        t=r["end"][2]
        check(previous is None or t>previous,"pod_order")
        if previous is not None and t-previous>GAP:
            gap+=1
            absent=False
        pods=r["data"]["items"].get(n,[])
        changed.update(p["uid"] for p in pods if p["uid"]!=uid)
        if pods:recurrence+=int(absent)
        elif first is None:first=r["end"][1]
        previous=t
        absent=not pods
    for r in reversed(rows):
        if r["data"]["items"].get(n) or (negatives and negatives[-1]["end"][2]-r["end"][2]>GAP):break
        negatives.append(r)
    confirmed=next((x["end"][1] for x in reversed(negatives)
                    if x["start"][0]-negatives[-1]["end"][2]>=S),None)
    return first,confirmed,gap,recurrence,len(changed)

def cpu(rows):
    meters=[]
    for row in rows:
        if row["kind"]!="metrics":continue
        point=[]
        for k in ("process_cpu_seconds_total","process_resident_memory_bytes"):
            matches=[float(s.split()[-1]) for s in row["data"] if s.startswith(k+" ")]
            check(len(matches)==1 and math.isfinite(matches[0]) and matches[0]>=0,"metric")
            point.append(matches[0])
        meters.append(point)
    check(len(meters)>=2 and all(r[0]>=l[0] for l,r in zip(meters,meters[1:])),"cpu_continuity")
    return dict(cpu_seconds=meters[-1][0]-meters[0][0],peak_rss=max(r[1] for r in meters))


def exact(t):
    # datetime.fromisoformat truncates fractional precision to microseconds.
    m=re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(?:Z|\+00:00)",t)
    check(m,"time_format")
    return utc(m[1]+"Z")+int(((m[2] or "")+"000000000")[:9])

def fix_anchor(previous,current,claim,event,ata,dep,public,mark,cutoff):
    x=decode(current["anchor"]["data"]["record"])
    old=decode(previous["anchor"]["data"]["record"])
    y=current["decision"]["data"]
    before=previous["decision"]["data"]
    st=claim["statement"]
    version=st["version"]
    ident=x["Binding"]
    generation=event["generation"]
    check(isinstance(version,int) and type(generation)==int and generation>1 and
          version==x["Version"]>old["Version"] and
          old["Generation"]==generation-1 and x["Generation"]==generation and
          before["generation"]==str(generation-1) and y["generation"]==str(generation),"grant_version")
    check(old["Binding"]==ident and ident["Image"]==st["subject"]==y["image"]==event["image"]
          and ident["AssessmentUID"]==y["assessmentUID"]==event["assessmentUID"]==ata["uid"]
          and ident["WorkloadUID"]==y["workloadUID"]==event["workloadUID"]==dep["uid"]
          and ident["Backend"]==y["backend"]==event["backend"]=="B" and HEX.fullmatch(ident["SpecHash"]),"grant_identity")
    check(st["status"]=="trusted" and st["reason"]=="TRG31 P3Fix drained renewal" and
          sha(pack(st))==claim["payload_sha256"]==x["Digest"] and
          public==claim["signing_key_b64"] and old["KeyPin"]==x["KeyPin"]==sha(pack(public)),"grant_digest")
    check(good(ata,"TRUSTED") and x["Action"]=="" and
          x["State"]==old["State"]==before["state"]==y["state"]==event["state"]=="TRUSTED"
          and before["operational"]==y["operational"]=="applied","grant_state")
    cond,=ata["condition"]
    check(cond["type"]=="TRG31Applied" and cond["status"]=="True" and cond["observedGeneration"]==1
          and cond["message"]=="generation=%s operational=applied"%generation,"grant_status")
    check(all(current[k]["rv"]!=previous[k]["rv"] and previous[k]["uid"]==current[k]["uid"]
              for k in ("anchor","decision")),"grant_mutation")
    start=exact(st["issued_at"])
    deadline=exact(y["expiresAt"])
    check(exact(old["Issued"])<start==exact(x["Issued"])<=exact(claim["server_committed_at"])<=
          exact(y["decidedAt"])==exact(x["Decided"])<=event["utc_ns"]<=mark,"grant_dates")
    check(deadline==exact(x["Expires"])==start+12*S and deadline-mark>505000000 and
          deadline-cutoff>5000000,"expired")
    return deadline

def fix_metrics(rows,ops,files,rank,doc,mark,phases,initial):
    targets=doc["fleet"]["targets"]
    size=len(targets)
    workers=doc["lineage"]["stimulus"]["workers"]
    check(doc["variant"]=="aks-p3fix-lease-v1-api-grace0" and doc["preparation_io_limit"]==6 and
          doc["require_lease_margin_ns"]==505000000,"fix_profile")
    groups=collections.defaultdict(list)
    for r in ops:groups[r["event"]].append(r)
    session=groups["trg31_multi_start"][0]["session"]
    steps=groups["trg31_multi_prepare"]
    check([x["phase"] for x in steps]==["drained","request","issued","appraised","pending","fenced","ready","released"]
         and all(x["session"]==session and x["io_limit"]==6 and x["targets"]==size and x["workers"]==workers
                 for x in steps),"phase_shape")
    timeline={x["phase"]:x["clock"] for x in steps}
    check(all(a["clock"]["hi_ns"]<=b["clock"]["lo_ns"] for a,b in zip(steps,steps[1:])),"phase_order")
    lo=timeline["drained"]["hi_ns"]
    hi=timeline["released"]["lo_ns"]
    check(lo<timeline["ready"]["hi_ns"]<mark["start"][0]<=mark["end"][2]<hi,"pausing")
    for x in groups["trg31_multi_dispatch"]+groups["trg31_multi_end"]:
        check(x["clock"]["hi_ns"]<lo or x["clock"]["lo_ns"]>hi,"dispatch_during_preparation")
    signals=phases["handoff"]
    check([(x["data"]["phase"],x["data"]["receive"]) for x in signals]==[
        ("pause",False),("drained",True),("request",True),("issued",False),("ready",True),("release",False)]
        and all(x["data"]["pin"]==sha(files["multi.json"]) for x in signals),"rendezvous")
    check(signals[0]["start"][0]<=lo<=signals[1]["end"][2] and
          signals[4]["end"][2]<=mark["start"][0] and mark["end"][2]<signals[5]["start"][0]<=hi,"signal_order")
    renew=index(groups["trg31_multi_renew"],"slot")
    check(set(renew)==set(range(size)),"renewals")
    calls=index(groups["trg31_multi_source"],"request_id")
    reloads=[x for x in groups["trg31_decision"] if lo<=x["mono_before_ns"]<=hi]
    renewal=index(reloads,"image")
    check(len(renewal)==size,"decisions")
    src=f"raw/pf-{rank:02d}/source/"
    key=base64.b64encode(files[src+"public.raw"]).decode()
    events=index([x for x in lines(files,src+"access.jsonl") if x["route"]=="get"],"request_id")
    old,=phases["prior_channels"]
    fresh,=phases["fresh"]
    initial_channels,final_channels=phases["channels"]
    gate,=phases["admission"]
    absent,=phases["np_absence"]
    check(absent["data"]["remaining"]==0 and absent["data"]["rv"] and
          timeline["ready"]["hi_ns"]<absent["start"][0]<=absent["end"][2]<mark["start"][0],"residual_policy")
    check(old["seq"]<fresh["seq"]<initial_channels["seq"]<gate["seq"]<mark["seq"]<final_channels["seq"] and
          timeline["request"]["hi_ns"]<=fresh["start"][0]<=fresh["end"][2]<=timeline["issued"]["lo_ns"],"refresh_sequence")
    queries=phases["revoke"]
    last=max(exact(x["data"]["signed"]["server_committed_at"]) for x in queries)
    deadline=[]
    rv=set()
    workload=set()
    def pair(values,n):
        return {k:values["data"][n]["trg31-"+k+"-"+n] for k in ("anchor","decision")}
    for i,t in enumerate(targets):
        n=t["workload"]
        ref=t["image"]
        check(n not in workload,"slot")
        workload.add(n)
        event=renewal[ref]
        req=renew[i]
        rid=req["request_id"]
        call=calls[rid]
        check(req["session"]==session and rid==f"{session}-pre-{i:02d}" and
              call["slot"]==req["slot"]==i and call["code"]==200 and call["transport_ok"],"renewal_call")
        access=events[call["collector_id"]]
        claim=fresh["data"][n]
        check(access["record"]==claim and access["subject"]==ref and
              timeline["issued"]["hi_ns"]<=req["clock"]["lo_ns"]<=call["start"]["lo_ns"]<=
              call["end_headers"]["hi_ns"]<=event["mono_before_ns"]<=event["mono_after_ns"]
              <=timeline["appraised"]["lo_ns"],"renewal_get")
        check(fresh["start"][1]-1000<=exact(claim["statement"]["issued_at"]) and
              exact(claim["server_committed_at"])<=fresh["end"][1]+1000,"signed_during_pause")
        prior=pair(old,n)
        actual=pair(initial_channels,n)
        for obj in actual.values():rv.add(obj["list_rv"])
        expiry=fix_anchor(prior,actual,claim,event,initial[A][n],initial[D][n],key,mark["end"][1],last)
        deadline.append(expiry)
    check(len(rv)==1 and all(rv) and gate["data"]==dict(count=size,expires_min=min(deadline)),"snapshot")
    pre=[x for x in phases["metrics"] if x["seq"]<mark["seq"]]
    check(len(pre)==2 and pre[0]["seq"]<old["seq"] and fresh["seq"]<pre[1]["seq"],"measurement_boundary")
    def count(r):
        return int(sum(float(line.split()[-1]) for line in r["data"] if line.startswith("trg31_multi_kube_requests_total{")))
    def cpu_pre(r):
        x,=[float(line.split()[-1]) for line in r["data"] if line.startswith("process_cpu_seconds_total ")]
        return x
    # Lower bound for complete refresh (4 + 7 reader calls and 4 writes per
    # subject). The first scrape can predate the final in-flight reconciliation.
    api=count(pre[1])-count(pre[0])
    check(api>=4*size+11,"request_accounting")
    check(cpu_pre(pre[1])>=cpu_pre(pre[0]),"cpu_pre")
    result=dict(valid_at_barrier=size,min_margin_ns=min(deadline)-mark["end"][1],
        min_commit_margin_ns=min(deadline)-last,refresh_ns=timeline["ready"]["hi_ns"]-timeline["request"]["lo_ns"],
        pause_ns=timeline["released"]["hi_ns"]-timeline["drained"]["lo_ns"],
        preparation_api_calls=api,preparation_io_limit=6,
        preparation_cpu_seconds=cpu_pre(pre[1])-cpu_pre(pre[0]))
    result.update(cpu([x for x in rows if x["seq"]>=pre[1]["seq"]]))
    return result

def _replay(receipt,op,doc,r,cleanup,files,clock):
    check(r["complete"] is True and r["operator_exit"]==0 and not r.get("unexpected_exit") and
          not r.get("forced_stop"),"not_acquired")
    size,workers,rank=(receipt[k] for k in ("size","workers","rank"))
    refs=verify_plan(doc,rank,workers,size)
    names=set(refs.values())
    start,finish=clock_check(clock,op)
    before,after=lines(files,"identity.jsonl")
    check(start<=before["mono_ns"]<after["mono_ns"]<=finish and before["position"]=="start" and
          after["position"]=="end" and before["sha256"]==op["pins"]["operator"] and
          all(before[k]==after[k] for k in ("identity","pid","exe","attempt","starttime","sha256")),"child")
    rows=lines(files,"samples.jsonl")
    registered={}
    phases=collections.defaultdict(list)
    for seq,row in enumerate(rows,1):
        k=row["kind"]
        check(row["seq"]==seq and start<=row["start"][0]<=row["start"][2]<=row["end"][0]
              <=row["end"][2]<=finish,"sequence")
        if k=="created":
            resource,name,uid,rv=row["data"]
            check(uid and rv and (resource,name) not in registered and uid not in registered.values(),"create")
            registered[resource,name]=uid
        if k in (A,D,"pods","replicasets"):
            items=row["data"]["items"]
            check(row["data"]["rv"] and set(items)<=names,"objects")
            if k in (A,D):
                check(set(items)==names and all(v["uid"]==registered[k,n] and v["rv"] for n,v in items.items()),"uids")
        phases[k].append(row)
    marks=phases["barrier"]
    check(len(marks)==1 and marks[0]["data"]==size,"barrier")
    mark=marks[0]
    marker=mark["end"][2]
    base=rows[:mark["seq"]-1]
    post=rows[mark["seq"]:]
    initial={r["kind"]:r["data"]["items"] for r in base if r["kind"] in (D,A,"replicasets","pods")}
    boot={x["data"][0]:x["data"][1] for x in phases["bootstrap"]}
    check(len(boot)==len(phases["bootstrap"])==size,"scale_up")
    for i,n in enumerate(refs.values()):
        parent=initial["replicasets"][n]
        p,=initial["pods"][n]
        dep=initial[D][n]
        check(dep["uid"]==boot[n]==parent["owner"] and parent["uid"]==p["owner"] and not p["deleting"]
              and p["ready"] and not p["restarts"] and p["container"] and p["node"]==doc["placements"][n]
              and p["imageID"].split("@")[-1].split("://")[-1] in doc["images"][i]
              and dep["scale"]==1 and not dep["marker"] and good(initial[A][n],"TRUSTED"),"initial_target")
    streams={k:[x for x in post if x["kind"]==k] for k in ("pods",A,D)}
    pods=streams["pods"]
    record,gets,denied=operator(files,refs,workers,doc,marker,pods[-1]["end"][2],registered)
    times,reads,signed=source_times(files,rank,refs,phases["revoke"],marker,gets)
    first,last=min(times.values()),max(times.values())
    check(all(rows[-1]["end"][1]-last>=60*S for rows in streams.values()),"followup")
    ch0,ch1=phases["channels"]
    check(ch0["seq"]<mark["seq"]<ch1["seq"],"snapshot_order")
    verified={}
    pre=final=0
    for n,t0 in times.items():
        key="trg31-decision-"+n
        x,y=(p["data"][n][key] for p in (ch0,ch1))
        check(x["uid"]==y["uid"] and all(z["data"]["assessmentUID"]==registered[A,n] and
              z["data"]["workloadUID"]==registered[D,n] and refs[z["data"]["image"]]==n and
              z["data"]["backend"]=="B" for z in (x,y)),"channel")
        pre+=int(x["data"]["state"]=="TRUSTED" and x["data"]["operational"]=="applied"
                 and utc(x["data"]["expiresAt"])>mark["end"][1])
        applied=y["data"]["state"]=="REVOKED" and y["data"]["operational"]=="applied"
        final+=applied
        loss,seen,gaps,back,replacements=absence(pods,n,initial["pods"][n][0]["uid"])
        observed=backward(streams[A],n,A,lambda x:good(x,"REVOKED"))
        zero=backward(streams[D],n,D,lambda x:x["scale"]==0 and x["marker"]=="true")
        check(observed is None or (reads[n] and n in denied),"revoked_proof")
        done=max(observed,zero,seen) if observed and zero and seen and reads[n] else None
        check(done is None or done>=t0,"time_order")
        def lag(t):return t-t0 if t is not None else None
        verified[n]=dict(t0=t0,read_ns=lag(min(reads[n],default=None)),first_absence_ns=lag(loss),
             scale_ns=lag(zero),status_ns=lag(observed),api_ns=lag(seen),verified_ns=lag(done),
             gaps=gaps,reappearances=back,replacements=replacements,channel_applied=applied)
    done=[v["t0"]+v["verified_ns"] for v in verified.values() if v["verified_ns"] is not None]
    counts={str(h):sum(v["verified_ns"] is not None and v["verified_ns"]<=h*S for v in verified.values()) for h in H}
    tail=None
    previous=None
    if len(done)==size:
        finish_all=max(done)
        for row in post:
            if row["kind"] not in streams:continue
            if row["kind"]=="pods":
                if previous and row["end"][2]-previous>GAP:tail=None
                previous=row["end"][2]
            if tail is None and row["end"][1]>=finish_all:tail=row["end"][2]
    span=min(xs[-1]["start"][0] for xs in streams.values())-tail if tail else None
    stable=span is not None and span>=3*S
    record.update(fix_metrics(rows,lines(files,"operator.jsonl"),files,rank,doc,mark,phases,initial))
    check(pre==size,"validity")
    record.update(size=size,outcome="ok" if counts["60"]==size and stable else "censored",
        by_horizon=counts,verified=verified,trigger_spread_ns=last-first,
        first_ns=min(done)-first if done else None,convergence_ns=max(done)-first if len(done)==size else None,
        pre_snapshot_applied_unexpired_at_barrier=pre,final_channel_applied=final,
        latest_follow_lower_ns=span,stable=stable)
    check(pack(record)==pack(r["analysis"]) and record["outcome"]==r["outcome"],"result_disagreement")
    if cleanup["complete"]:
        for n in names:
            for k in ("trg31-decision-","trg31-anchor-"):
                registered["configmaps",k+n]=ch1["data"][n][k+n]["uid"]
        deleted=cleanup["deleted"]
        check(len(deleted)==len(registered) and
              {(x["resource"],x["name"]):x["uid"] for x in deleted}==registered,"cleanup_uids")
    del record["verified"]
    receipt.update(record)
    receipt.update(unit=receipt["id"],status=record["outcome"],raw_sha256=receipt["archive_sha256"],
        scientific_replay=True,signed_statements=signed,api_gaps_per_wave=max(v["gaps"] for v in verified.values()),
        reappearances=sum(v["reappearances"] for v in verified.values()),replacements=sum(v["replacements"] for v in verified.values()),
        all_pre_snapshot_applied_unexpired_at_barrier=pre==size,profile="AKS-3.1-multi-B-P3fix-v1",kubelet_usage=False)
    return receipt

def audit(read,rank,attempt=1,expected=None):
    """Verify one acquisition; never use the producer's numbers as inputs."""
    try:return _replay(*_backup(read,rank,attempt,expected))
    except Reject:raise
    except Exception:raise Reject("missing_or_malformed_proof") from None

def verify(copie1,copie2,unit,attempt=1,expected=None):
    """Same interface as the other direct88 readers with numeric attempts."""
    match=[i for i,v in enumerate(ORDER,1) if unit==f"p3-{1+(i-1)//16:02d}-{v}"]
    check(len(match)==1 and copie1 is not copie2,"pair")
    rank=match[0]
    prefix=tag(rank,attempt)
    def read(which,relative):
        check(relative.startswith(prefix),"prefix")
        return (copie1,copie2)[which][relative[len(prefix):]]
    return audit(read,rank,attempt,expected)

def main():
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("left",type=Path)
    parser.add_argument("right",type=Path)
    parser.add_argument("rank",type=int)
    parser.add_argument("--attempt",type=int,default=1)
    parser.add_argument("--expected")
    parser.add_argument("--backup",action="store_true")
    args=parser.parse_args()
    roots=[args.left.resolve(),args.right.resolve()]
    check(roots[0]!=roots[1],"distinct_roots")
    def read(which,relative):
        p=roots[which]/relative
        check(p.resolve()==p and p.is_file() and p.stat().st_size<=CAP,"path")
        return p.read_bytes()
    result=(validate_backup if args.backup else audit)(read,args.rank,args.attempt,args.expected)
    print(pack(result).decode())

if __name__=="__main__":
    try:main()
    except Reject as err:
        print(pack(dict(verified=False,error=str(err))).decode())
        raise SystemExit(3)
