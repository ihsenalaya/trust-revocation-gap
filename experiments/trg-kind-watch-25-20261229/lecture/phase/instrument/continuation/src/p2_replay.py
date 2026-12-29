"""Recompute the evidence from the original Kubernetes lists, watches and probe logs."""
import base64
import collections
import hashlib
import json
from pathlib import Path
import re
from . import p2, p2_evidence as ev, p5_source, status_join
from .p2 import NS, require
from tools import p2_images

ROOT = Path(__file__).resolve().parents[1]
NAME = "trg-cilium-3b4e2d1"
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
ROLES = ("target","witness","client")
FLOWS = ("target","witness","target_health","witness_health")
KIND = dict(pods="Pod", deployments="Deployment", replicasets="ReplicaSet", policies="NetworkPolicy",
            cnp="CiliumNetworkPolicy", ccnp="CiliumClusterwideNetworkPolicy",
            ata="ArtifactTrustAssessment")
WATCH = ("policies","cnp","ccnp","pods","deployments","replicasets","ata")


def records(file):
    return [json.loads(row) for row in file.read_bytes().splitlines()]


def check_plan(trial):
    plan = records(ROOT/"manifests/p2-plan.jsonl")
    require(plan == p2.plan() and type(trial["trial"]) == int and 1 <= trial["trial"] <= 40,
            "P2 plan or ordinal drift")
    slot = plan[trial["trial"]-1]
    require(all(trial.get(k) == v for k,v in slot.items() if k != "experiment")
            and trial.get("exp","p2") == "p2" and trial.get("workers",1) == 1, "wrong cell")
    return slot


def prepare(meta):
    check_plan(meta["trial"])
    cfg = json.loads(p2_images.LOCK.read_bytes())
    require(meta["campaign"] == CAMPAIGN and re.fullmatch(r"trg-[0-9a-f]{12}",meta["namespace"])
            and meta["attempt"].endswith("-"+meta["namespace"][4:]), "wrong P2 identity")
    return dict(campaign=CAMPAIGN,namespace=meta["namespace"],attempt=meta["attempt"],
                target_ref=p2_images.verified(cfg, "target")["artifact_ref"],
                other_ref=p2_images.verified(cfg, "other")["artifact_ref"],
                target_node=NAME+"-worker",service_account="workload")


def items(snapshot, k, ns):
    listing = snapshot[k]
    require(listing["kind"] == KIND[k]+"List" and listing["metadata"]["resourceVersion"]
            and not listing["metadata"].get("continue") and isinstance(listing["items"],list),
            "truncated "+k)
    for i in listing["items"]:
        m = i["metadata"]
        require(m["uid"] and m.get("namespace") == (None if k == "ccnp" else ns)
                and i.setdefault("kind",KIND[k]) == KIND[k], "wrong resource type")
    return listing["items"]


def role(obj):
    return obj["metadata"]["labels"][p2.ROLE]


def by_role(snapshot, k, ns):
    seq = items(snapshot,k,ns)
    require(len(seq)==len(set(role(obj) for obj in seq)), "ambiguous role")
    return {role(obj):obj for obj in seq}


def inspect(meta, snap, previous=None, withdrawn=False):
    params = prepare(meta)
    ns = params["namespace"]
    expected = p2.manifests(**params)
    require(not items(snap,"cnp",ns) and not items(snap,"ccnp",ns), "competing Cilium policy")
    dep = by_role(snap,"deployments",ns)
    rs = by_role(snap,"replicasets",ns)
    pods = by_role(snap,"pods",ns)
    [ata] = items(snap,"ata",ns)
    np = items(snap,"policies",ns)
    require(set(pods)==set(ROLES) and set(dep)==set(rs)=={"target","witness"},
            "unexpected workload")
    result = p2.inspect_snapshot(expected,dep["target"],rs["target"],ata,snap["pods"],
                snap["policies"],active=bool(np),previous=previous,withdrawn=withdrawn)
    ids = result["identities"]
    placement = meta["trial"]["placement"]
    client_node = NAME+"-worker"+("2" if placement == "inter" else "")
    require(ids["target"]["node"] == params["target_node"] and ids["client"]["node"] == client_node
            and result["placement"] == placement, "wrong path")
    p2._owner(rs["witness"],"Deployment",dep["witness"])
    p2._owner(pods["witness"],"ReplicaSet",rs["witness"])
    endpoints = [ids[k][field] for k in ("target","witness") for field in ("ip","uid")]
    [client] = p2.manifests(**params,client_node=client_node,endpoints=endpoints)
    expected_spec = {k:e["spec"]["template"]["spec"] for k,e in zip(ROLES,expected[1:3])}
    expected_spec["client"] = client["spec"]
    lock = json.loads(p2_images.LOCK.read_bytes())
    for k,obj in pods.items():
        spec = obj["spec"]
        container = spec["containers"][0]
        ref = expected_spec[k]["containers"][0]
        require(ids[k]["name"] and spec["serviceAccountName"] == "workload" and
                spec["automountServiceAccountToken"] is False and
                not spec.get("hostNetwork") and not spec.get("initContainers") and
                not spec.get("ephemeralContainers") and
                all(container[f] == ref[f] for f in ("command","args","image","imagePullPolicy"))
                and [v["configMap"]["name"] for v in spec["volumes"] if "configMap" in v] ==
                    [expected[0]["metadata"]["name"]], "unexpected probe")
        p2_images.verified(lock,k,ids[k]["image_id"])
    return result


def clocks(rows, meta):
    require(rows and all(r["campaign"] == CAMPAIGN and r["attempt"] == meta["attempt"]
                and (r["status"] != "OK" or r.get("response_uid")==r["dest_uid"]) for r in rows),
            "wrong probe population")
    same = all(r["clock_id"] == meta["clock_id"] for r in rows)
    # CLOCK_REALTIME is shared by the containers on this Linux boot. Also reject steps
    # or a time namespace which changes the monotonic origin during the experiment.
    diffs = [r["start_utc_ns"]-r["start_mono_ns"] for r in rows]
    diffs += [meta["epoch"]["utc_ns"]-meta["epoch"]["mono_ns"]]
    require(same and max(diffs)-min(diffs) <= 5_000_000, "unverified clock continuity")
    return {r["node"]:[0,0] for r in rows}


def baseline(rows, meta, initial, now):
    ids = initial["identities"]
    offsets = clocks(rows,meta)
    for flow in FLOWS:
        seq = sorted((p2._align(r,offsets,ids) for r in rows if r["flow"]==flow),
                     key=lambda r:r["seq"])[-p2.MIN_RUN:]
        if not p2._healthy(seq) or not 0 <= now-seq[-1]["end"][1] <= p2.MAX_GAP:
            return False
    return True


def origin(events, meta, policy, t0):
    """Bound actual creation by the observed controller POST and timestamp precision."""
    ns = meta["namespace"]
    path = "/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies"
    [post] = [e for e in events if e["method"] == "POST" and e["path"] == path]
    podpath = "/api/v1/namespaces/"+ns+"/pods/"+meta["target_name"]
    patch = [e for e in events if e["method"]=="PATCH" and e["path"]==podpath
             and not e["failed"] and e["code"]==200 and t0[0] <= e["start_ns"] <=
             e["headers_ns"] <= post["start_ns"]]
    require(len(patch)==1 and post.get("reconcile_id") and patch[0]["reconcile_id"]==post["reconcile_id"] and post["code"]==201 and not post["failed"] and post["start_ns"] >= t0[0],
            "missing controller origin")
    created = ev.utc(policy["metadata"]["creationTimestamp"])
    bounds = [max(created,post["start_ns"]),min(created+NS-1,post["headers_ns"])]
    p2._pair(bounds)
    return dict(uid=policy["metadata"]["uid"], creation_ns=bounds,
                post_seq=post["sequence"], patch_seq=patch[-1]["sequence"],reconcile_id=post["reconcile_id"])


def continuity(meta, begin, end, stop, watches, policy, deletion, t0, empty):
    """One watch per unfiltered list. A failed watch invalidates causal inference."""
    ns = meta["namespace"]
    for k in WATCH:
        rv = (empty if k in ("cnp","ccnp","policies") else begin)[k]["metadata"]["resourceVersion"]
        objects = {o["metadata"]["uid"]:o for o in items(begin,k,ns)}
        added = deleted = 0
        labelled = False
        through = 0
        for part in watches[k]:
            require(part["rv"] == rv and part["rc"] == 0 and part["start_ns"] <= part["end_ns"],
                    "interrupted watch")
            through = part["end_ns"]
            for event in part["events"]:
                obj = event["object"]
                m = obj["metadata"]
                rv = m["resourceVersion"]
                if event["type"]=="BOOKMARK":
                    continue
                require(obj["kind"]==KIND[k] and m.get("namespace")== (None if k=="ccnp" else ns),
                        "out of scope")
                uid = m["uid"]
                if k=="policies":
                    require(policy and uid == policy["metadata"]["uid"] and
                            m["name"]==policy["metadata"]["name"] and obj["spec"]==policy["spec"]
                            and through >= t0[0], "policy conflict")
                    if event["type"]=="ADDED":
                        added += 1
                    elif event["type"]=="DELETED":
                        require(added==1 and deletion and through >= deletion["start_ns"],
                                "premature policy removal")
                        deleted += 1
                    else:
                        require(event["type"]=="MODIFIED" and added==1 and not deleted,
                                "unrecognized policy event")
                    continue
                require(k not in ("cnp","ccnp") and uid in objects and
                        event["type"]=="MODIFIED" and not m.get("deletionTimestamp"),
                        "unexpected lifecycle or competing policy")
                old = objects[uid]
                require(old["metadata"]["name"]==m["name"] and obj["spec"]==old["spec"],
                        "resource changed")
                if k=="pods":
                    a,b = old["status"],obj["status"]
                    for key in ("containerID","imageID","restartCount"):
                        require(a["containerStatuses"][0][key]==b["containerStatuses"][0][key],
                                "probe replaced")
                    require(a["podIP"]==b["podIP"] and b["phase"]=="Running", "IP reused")
                    other = dict(m["labels"])
                    label = other.pop(p2.QUARANTINE,None)
                    require(other == old["metadata"]["labels"], "pod selector changed")
                    if role(obj)=="target":
                        require(not labelled or label=="true", "selector lost")
                        labelled = label=="true"
                    require(label is None or policy and role(obj)=="target" and label=="true",
                            "unintended quarantine")
        require(through >= stop, "short watch")
        if k=="policies":
            require(added==int(bool(policy)) and deleted==int(bool(deletion)), "missing policy event")
        if k=="pods":
            require(labelled==bool(policy), "label transition not observed")
        if k!="policies":
            require({o["metadata"]["uid"] for o in items(end,k,ns)}==set(objects), "resource replaced")


def link(ata, accesses, key, phase, initial=None):
    state = "revoked" if phase=="quarantine" else "trusted"
    selected = [a for a in accesses if a["route"]=="get" and
                a.get("record",{}).get("statement",{}).get("status")==state]
    require(selected, "source not read")
    return p2.signed_link(ata,selected[0],key,p5_source.source.verify_statement,phase=phase,initial=initial)


def action_chain(meta, access, ata, policy):
    """Match the GET, collector, decision, action and write from this one reconciliation."""
    rid = access["request_id"]
    attempt = meta["attempt"]
    [collector] = [c for c in records(ROOT/"logs"/(attempt+"-collector.jsonl"))
                   if c["request_id"]==rid]
    require(rid and not collector["failed"] and collector["source_type"]=="ControlledEvidence"
        and collector["strategy"]=="PeriodicUniform" and collector["artifact_ref"]==ata["spec"]["artifactRef"]
        and collector["start_mono_ns"]<=access["start"]["mono_ns"]<=collector["end_mono_ns"],
        "controlled read not attributable")
    [link] = [e for e in status_join.for_attempt(ROOT,attempt)
              if e["reconcile_id"]==collector["reconcile_id"]]
    require(link["uid"]==ata["metadata"]["uid"] and link["name"]==ata["metadata"]["name"],
            "foreign decision")
    result = dict(request_id=rid,reconcile_id=link["reconcile_id"],
                  status_evidence=link["evidence"],status_http=link["http_code"],
                  write_mono_ns=link["write_bounds"])
    if policy:
        decision = link["decision"]
        [patch] = [c for c in link["actions"] if c["sequence"]==policy["patch_seq"]]
        [post] = [c for c in link["actions"] if c["sequence"]==policy["post_seq"]]
        require(policy["reconcile_id"]==link["reconcile_id"] and
                decision["state"]=="REVOKED" and decision["action"]=="quarantine" and
                decision["uid"]==link["uid"] and collector["end_mono_ns"]<=decision["mono_ns"]<=
                patch["start_clock_mono_ns"]<=patch["headers_clock_mono_ns"]<=
                post["start_clock_mono_ns"]<=post["headers_clock_mono_ns"], "wrong enforcement chain")
        result.update(decision_ns=decision["utc_ns"],
            label_ns=[patch["start_ns"],patch["headers_ns"]],
            create_ns=[post["start_ns"],post["headers_ns"]])
    return result


def source(meta, data, path, t0, policy):
    key = base64.b64encode((path/"source/public.raw").read_bytes()).decode()
    require(key==meta["key"],"key changed")
    journal = records(path/"source/access.jsonl")
    expected_ref = prepare(meta)["target_ref"]
    require(all(a["status"]=="OK" and a["campaign"]==CAMPAIGN and a["attempt"]==meta["attempt"]
                and a["route"] in ("revoke","get") and
                a["subject"]==expected_ref for a in journal), "unknown source read")
    require(meta["version"]=="2.5-kind" and meta["phase"]==ROOT.parent.parent.name,"wrong phase")
    arm = meta["trial"]["arm"]
    issued = records(path/"source/evidence_log.jsonl")
    require(len(issued)==1+int(arm=="quarantine") and all(p5_source.source.verify_statement(r)
        and r["signing_key_b64"]==key for r in issued), "source ledger")
    posts = [a for a in journal if a["route"]=="revoke"]
    require(len(posts)==int(arm=="quarantine"),"wrong number of mutations")
    if posts:
        post = posts[0]
        signed = post["record"]
        require(signed["payload_sha256"]==issued[-1]["payload_sha256"] and
                p5_source.source.verify_statement(signed) and post["method"]=="POST" and
                t0 == [post["start"]["utc_ns"],post["end"]["utc_ns"]] and
                t0[0] <= ev.utc(signed["statement"]["issued_at"])+999 and
                ev.utc(signed["statement"]["issued_at"]) <= ev.utc(signed["server_committed_at"]) <= t0[1],
                "source mutation time")
    bef = link(data["before"]["ata"]["items"][0],[a for a in journal if a["end"]["utc_ns"]<t0[0]],
               key,"before")
    later = [a for a in journal if a["end"]["utc_ns"]>=t0[0] and
             a["start"]["utc_ns"] <= data["after_ns"]]
    after = link(data["after"]["ata"]["items"][0],later,key,arm,bef)
    require(after["payload_sha256"]==issued[-1]["payload_sha256"] and
            bef["payload_sha256"]==issued[0]["payload_sha256"],"wrong signed evidence")
    access = next(a for a in later if a["event_id"]==after["event_id"])
    chain = action_chain(meta,access,data["after"]["ata"]["items"][0],policy)
    return dict(before=bef,after=after,chain=chain,read_ns=[access["start"]["utc_ns"],access["end"]["utc_ns"]],
                issued_ns=ev.utc(issued[-1]["statement"]["issued_at"]) if posts else None,
                committed_ns=ev.utc(posts[0]["record"]["server_committed_at"]) if posts else None)


def replay(path):
    path = Path(path)
    require(path==path.resolve() and path.parent in (ROOT/"raw",ROOT/"pilots"), "wrong source")
    data = json.loads((path/"p2.json").read_bytes())
    meta,t0 = data["meta"],data["t0"]
    require(meta["version"]=="2.5-kind" and meta["phase"]==ROOT.parent.parent.name,"wrong phase")
    arm = meta["trial"]["arm"]
    ns = meta["namespace"]
    require(meta["attempt"]==path.name and meta["pilot"]==(path.parent.name=="pilots") and
            data["after_ns"]>=t0[1]+60*NS and data["stop_ns"]>=data["after_ns"], "wrong horizon")
    initial = inspect(meta,data["before"])
    require(initial["policy_uid"] is None and meta["target_name"]==initial["identities"]["target"]["name"],
            "unverified initial state")
    rows = [r for role_name in ROLES for r in records(path/(role_name+".jsonl"))]
    offsets = clocks(rows,meta)
    problems = []
    from . import watch25
    try:
        require(watch25.prove(path,data)==data["watch_proof"],"durable watch mismatch")
    except (TypeError,KeyError,ValueError,AttributeError,IndexError,OSError) as exc:
        problems.append("watch_integrity:"+type(exc).__name__)
    active = None
    policy = removal = signed = None
    timeline = []
    normalized = []
    forwards = []
    visibility = {}
    try:
        for k in ("policies","cnp","ccnp"):
            require(not items(data["empty"],k,ns) and not items(data["before"],k,ns), "preexisting policy")
        if data["meta"]["operator"] != data["operator_end"]:
            raise ValueError("operator changed")
        current = inspect(meta,data["after"],initial)
        if current["policy_uid"]:
            [active] = data["after"]["policies"]["items"]
            require(arm=="quarantine","unexpected policy")
            transport = records(ROOT/"logs"/(path.name+"-transport.jsonl"))
            policy = origin(transport,meta,active,t0)
            require(policy["creation_ns"][1]<=data["after_ns"],"late creation")
            deletion = data["deletion"]
            require(deletion and deletion["uid"]==current["policy_uid"] and
                    deletion["start_ns"]>=data["after_ns"] and
                    deletion["start_ns"]<=deletion["end_ns"]<=data["stop_ns"]-15*NS,
                    "withdrawal missing or early")
            require(deletion["request"]["preconditions"]==dict(uid=current["policy_uid"],
                    resourceVersion=active["metadata"]["resourceVersion"]), "incorrect precondition")
            inspect(meta,data["final"],current,withdrawn=True)
            removal = [deletion["start_ns"],deletion["end_ns"]]
        elif data["deletion"]:
            raise ValueError("unexpected withdrawal")
        watches = {k:records(path/("watch-"+k+".jsonl")) for k in WATCH}
        continuity(meta,data["before"],data["final"],data["stop_ns"],watches,active,
                   data["deletion"],t0,data["empty"])
        timeline = [dict(through_ns=piece["end_ns"],state=event["object"]["status"].get("trustState"),
                       action=event["object"]["status"].get("currentEnforcementAction"),
                       version=event["object"]["metadata"]["resourceVersion"])
                    for piece in watches["ata"] for event in piece["events"]
                    if event["type"]=="MODIFIED"]
    except (TypeError,KeyError,ValueError,AttributeError,IndexError,OSError) as exc:
        problems.append("lifecycle:"+type(exc).__name__)
    try:
        signed = source(meta,data,path,t0,policy)
    except (TypeError,KeyError,ValueError,AttributeError,IndexError,OSError) as exc:
        problems.append("signed_source:"+type(exc).__name__)
    samples = records(path/"cilium.jsonl")
    events = [raw for s in samples if s.get("flows") for raw in s["flows"]]
    from . import binding24
    try:
        binding24.continuity(path,data,initial,records(path/"watch-ceps.jsonl"))
    except (TypeError,KeyError,ValueError,AttributeError,IndexError,OSError) as exc:
        problems.append("cep_lifecycle:"+type(exc).__name__)
    normalized, forwards, visibility = ev.verdicts(events,samples,
                                                  initial,ns,active,t0,lifecycle=(policy["creation_ns"][1],data["deletion"]["start_ns"]) if policy and data.get("deletion") else None)
    visibility["collection_errors"] = sum(bool(s.get("errors")) for s in samples)
    visibility["samples"] = len(samples)
    if not samples or not events:
        problems.append("no_hubble_flow")
    if (data["agent_final"]!=meta["cilium"] or
        meta["cilium"]["local"]["image"]!=ev.AGENT or meta["cilium"]["operator"]["image"]!=ev.OPERATOR
        or meta["cilium"]["local"]["node"]!=initial["identities"]["target"]["node"] or
        not all(s["agent"]==meta["cilium"]["local"]["uid"] for s in samples)):
        problems.append("agent_changed")
    if visibility["uuid_conflicts"]:
        problems.append("hubble_uuid_conflict")
    if arm=="quarantine" and active and not normalized:
        problems.append("no_identifiable_rule")
    if problems:
        normalized = []
    report = p2.analyze(rows,arm=arm,initial=initial,offsets=offsets,t0=t0,policy=policy,
                        verdicts=normalized,removal_ns=removal)
    if arm=="control":
        paired = set()
        for row in rows:
            if row["flow"]=="target" and row["status"]=="OK" and any(
                    f["source_port"]==row["source_port"] and
                    row["start_utc_ns"]<=f["time_ns"]<=row["end_utc_ns"] for f in forwards):
                paired.add(row["event_id"])
        visibility["forwarded_probes"] = len(paired)
        if len(paired)<5 or visibility["dropped"]:
            problems.append("negative_visibility")
    attribution = report.get("attribution")
    if attribution:
        attribution["methods"] = [next(v["method"] for v in normalized if v["raw_event_id"]==eid)
                                   for eid in attribution["verdicts"]]
    status = report["status"]
    complete = not problems and (status=="CONTROL_OK" if arm=="control" else
        status=="POLICY_BLOCK_OBSERVED" and bool(report["recovery"]) and all(report["recovery"].values()))
    if status=="INVALID_BASELINE":
        raise ValueError("invalid initial five probes")
    summary = dict(version=meta["version"],phase=meta["phase"],p2=status,attempt=path.name,trial=check_plan(meta["trial"]),
        status="ok" if complete else ("censored" if status=="NO_STABLE_LOSS_BY_HORIZON"
                                     and not problems else "failed"),
        causal="confirmed" if attribution else "indeterminate" if arm=="quarantine" else "control",
        t0=t0,problems=problems,source=signed,visibility=visibility,report=report,
        ata_observations=timeline,wall_probe_bytes=sum((path/(k+".jsonl")).stat().st_size for k in ROLES))
    return json.loads(json.dumps(summary, allow_nan=False))


def require_admission(stage, trial, *, current_attempt=None):
    """Check under the runner lock, before lab.run and again inside the active attempt.

    A progress cell is descriptive. Qualification needs the complete private replay,
    its status join, the terminal ledger row and the later replay acknowledgement.
    """
    from . import lab, outcome, runner
    require(lab.C == CAMPAIGN and lab.LANE == "p2" and lab.ROOT == ROOT == runner.ROOT,
            "wrong P2 campaign or lane")
    protocol = (ROOT / "protocol.yaml").read_bytes()
    phase = hashlib.sha256(protocol).hexdigest()
    frozen = json.loads(protocol)
    plan = frozen["p2"]
    slots = p2.plan()
    require(frozen["campaign"] == CAMPAIGN and frozen["stage"] == "frozen"
            and plan == [dict(slot, exp="p2", id=f"p2-plan-{slot['trial']:02d}", workers=1)
                         for slot in slots], "P2 frozen plan drift")
    slot = check_plan(trial)
    require(stage in ("pilot", "main") and trial == plan[slot["trial"] - 1],
            "foreign P2 request")
    journal = runner.journal()
    _, pending = runner.validate(journal)
    require([r["attempt"] for r in pending] == ([] if current_attempt is None
            else [current_attempt]), "unexpected pending attempt")
    require(frozen["version"]=="2.5-kind" and frozen["amendment"]["phase"]==ROOT.parent.parent.name,"wrong subphase")
    if ROOT.parent.parent.name=="instrument":
        require(stage=="pilot" and slot["trial"]==1,"only the designated control")
    else:
        from .gate24 import qualify
        qualify(frozen)
    order = [("pilot", 1), ("pilot", 4)] + [("main", i) for i in range(1, len(plan)+1)]
    starts, ends, receipts = [], {}, collections.defaultdict(list)
    for index, row in enumerate(journal):
        tag = row["tag"]
        if tag == "start" and (row["lane"] == "p2" or row["plan"].get("exp") == "p2"
                               or row["trial"].startswith("p2-plan-")):
            starts.append((index, row))
        elif tag == "end":
            ends[row["attempt"]] = (index, row)
        elif tag == "replayed":
            receipts[row["attempt"]].append((index, row))
    known = {start["attempt"] for _, start in starts}
    require(all(attempt in known or not any(m.get("lane") == "p2"
                or m.get("trial", "").startswith("p2-plan-") for _, m in marks)
                for attempt, marks in receipts.items()), "orphan P2 replay")
    position = 0
    pilots = []
    for i, (start_at, start) in enumerate(starts):
        next_start = starts[i+1][0] if i+1 < len(starts) else len(journal)
        require(position < len(order), "P2 plan already complete")
        expected_stage, ordinal = order[position]
        task = plan[ordinal-1]
        attempt = start["attempt"]
        require(start["stage"] == expected_stage and start["plan"] == task
                and type(start["plan"]["trial"]) is int
                and start["lane"] == "p2" and start["campaign"] == CAMPAIGN
                and start["protocol"] == lab.expected_protocol(start)
                and re.fullmatch(r"trg-[0-9a-f]{12}", start["namespace"])
                and attempt == expected_stage + "-" + task["id"] + "-" + start["namespace"][4:],
                "wrong P2 order, identity or protocol")
        marks = receipts.get(attempt, [])
        if attempt == current_attempt:
            require(i+1 == len(starts) and attempt not in ends and not marks
                    and start["protocol"] == phase, "active P2 attempt already closed")
            continue
        end_at, end = ends[attempt]
        require(start_at < end_at < next_start, "overlapping P2 attempts")
        if end["status"] == "invalid":
            # Never use a later instrumentation incident to erase an existing outcome.
            result = ROOT / "logs" / (attempt + "-result.jsonl")
            error = end.get("error")
            technical = (isinstance(error, str) and
                (error in ("interruption", "SystemExit", "KeyboardInterrupt", "TimeoutExpired",
                           "InvalidOutcome") or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*Error", error)))
            require(not marks and technical
                    and not result.exists() and not result.is_symlink(),
                    "undocumented incident or recorded P2 outcome")
            directory = ROOT / ("pilots" if expected_stage == "pilot" else "raw") / attempt
            snapshot = directory / "p2.json"
            require(not snapshot.is_symlink(), "linked P2 evidence")
            if snapshot.exists():
                # The manager may have failed between capture and the result write.
                # Preserve any independently reconstructible scientific outcome.
                try:
                    observed = replay(directory)
                except ValueError as exc:
                    require(type(exc).__name__ == error, "inconsistent technical incident")
                else:
                    require(observed["status"] not in runner.TERMINAL,
                            "terminal P2 evidence cannot be retried")
            continue
        require(start["protocol"] == phase and len(marks) == 1, "unverified P2 phase or replay")
        replay_at, ack = marks[0]
        require(end_at < replay_at < next_start and all(ack[k] == start[k]
                for k in ("campaign","lane","stage","trial","attempt")), "P2 replay out of sequence")
        if expected_stage == "pilot":
            require(end["status"] == "ok", "unsuccessful P2 pilot")
            pilots.append((end, ordinal))
        position += 1
    require(position < len(order) and order[position] == (stage, slot["trial"]),
            "P2 qualification missing or scientific retry")
    if current_attempt is not None:
        require(starts and starts[-1][1]["attempt"] == current_attempt, "foreign active attempt")
    for end, ordinal in pilots:
        result = runner.replay(end)
        expected = "POLICY_BLOCK_OBSERVED" if ordinal == 1 else "CONTROL_OK"
        require(outcome.validate(end["plan"], "pilot", result, attempt=end["attempt"]) == "ok"
                and result["trial"] == slots[ordinal-1] and result["p2"] == expected,
                "P2 pilot did not meet its native qualification")


def progress(root=ROOT,verify=True,pilots_only=False):
    """Count plan slots once. Never mix pilot or retried attempts with the primary denominator."""
    reg = root/"logs/attempts.jsonl"
    log = records(reg) if reg.exists() else []
    result = {}
    for stage in (("pilot",) if pilots_only else ("pilot","main")):
        starts = [r for r in log if r["tag"]=="start" and r["stage"]==stage
                  and r["plan"].get("exp")=="p2" and r["campaign"]==CAMPAIGN]
        accepted = {}
        count = collections.Counter()
        for s in starts:
            slot = check_plan(s["plan"])
            ends = [r for r in log if r["tag"]=="end" and r["attempt"]==s["attempt"]]
            require(len(ends)<=1,"duplicate closure")
            if not ends:
                count["unfinished"] += 1
                continue
            status = ends[0]["status"]
            count[status] += 1
            if status=="invalid":
                continue
            ordinal = slot["trial"]
            require(ordinal not in accepted,"duplicate completed P2 slot")
            [row] = records(root/"logs"/(s["attempt"]+"-result.jsonl"))
            require(row["trial"]==slot and row["status"]==status and row["attempt"]==s["attempt"],
                    "result drift")
            if verify:
                check = replay(root/("pilots" if stage=="pilot" else "raw")/s["attempt"])
                require(row==check,"replay mismatch")
            accepted[ordinal] = dict(trial=ordinal,attempt=s["attempt"],arm=slot["arm"],
                placement=slot["placement"],status=status,observed=row["p2"],causal=row["causal"])
        want = [1,4] if stage=="pilot" else list(range(1,41))
        require(set(accepted).issubset(want),"unexpected P2 ordinal")
        result[stage] = dict(planned=len(want),attempts=len(starts),counts=dict(count),
            completed=len(accepted),remaining=[i for i in want if i not in accepted],
            confirmed=sum(a["causal"]=="confirmed" for a in accepted.values()),
            arms=dict(collections.Counter(a["arm"] for a in accepted.values())),
            cells=list(accepted.values()))
    pos, neg = result["pilot"]["cells"], ["POLICY_BLOCK_OBSERVED","CONTROL_OK"]
    result["available"] = (verify and [c["trial"] for c in pos]==[1,4] and
        [c["observed"] for c in pos]==neg and all(c["status"]=="ok" for c in pos))
    return result
