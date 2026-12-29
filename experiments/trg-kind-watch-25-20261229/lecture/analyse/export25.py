#!/usr/bin/env python3
"""Extrait P2 d'un instantané scellé, sans dépendance au contrôleur ni service en ligne.

Arguments publics du programme : protocol.yaml, instantané et destination neuve.
Les objets sont reconstruits par liste blanche. Aucun journal brut n'est republié.
"""
from collections import Counter, defaultdict
from datetime import datetime
import argparse
import calendar
import hashlib
import importlib.util
import json
from pathlib import Path
import re

VERSION = "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"
CAMPAIGN = "trg-kind-20261228t1329z-3b4e2d1"
PARENT_JOURNAL = "be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226"
PARENT_BYTES = 897866
ROLES = ("target","witness","client")
FLOWS = ("target","witness","target_health","witness_health")
STATES = ("OK","REFUSED","TIMEOUT","HTTP_ERROR","PROBE_ERROR","TARGET_UNAVAILABLE","IDENTITY_ERROR")
OUTCOMES = ("UNKNOWN","INVALID_BASELINE","INCOMPLETE_CONTROL","CONTROL_DISRUPTED","CONTROL_OK",
            "INCOMPLETE_OBSERVATION","TARGET_UNAVAILABLE","NO_STABLE_LOSS_BY_HORIZON",
            "REACHABILITY_LOSS","POLICY_BLOCK_OBSERVED")
NS = 10**9


def check(ok, reason="preuve non conforme"):
    if not ok:
        raise ValueError(reason)


def one(values):
    rows = list(values)
    check(len(rows) == 1, "preuve absente ou ambiguë")
    return rows[0]


def integer(x):
    check(type(x) is int)
    return x


def label(x, allowed):
    check(x in allowed, "catégorie inattendue")
    return x


def utc_ns(value):
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|\+00:00)", value)
    check(m, "date invalide")
    t = datetime.strptime(m[1], "%Y-%m-%dT%H:%M:%S")
    return calendar.timegm(t.timetuple())*NS + int((m[2] or "").ljust(9,"0"))


def encode(value):
    return json.dumps(value, separators=(",",":"), sort_keys=True, ensure_ascii=True, allow_nan=False)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_value(data):
    def pairs(items):
        result = dict(items)
        check(len(result) == len(items), "champ dupliqué")
        return result
    return json.loads(data, object_pairs_hook=pairs)


class Evidence:
    def __init__(self, path):
        self.base = path.resolve(strict=True)
        manifest = self.base/"SHA256SUMS"
        check(manifest.is_file() and not manifest.is_symlink())
        self.index = {}
        for line in manifest.read_text(encoding="utf-8").splitlines():
            digest, key = line.split(maxsplit=1)
            key = key.removeprefix("*").removeprefix("./")
            check(re.fullmatch("[0-9a-f]{64}", digest) and key not in self.index)
            self.index[key] = digest

    def read(self, rel, optional=False):
        valid = (rel in {"logs/attempts.jsonl", "inventory/p2-bootstrap.jsonl"} or
                 re.fullmatch(r"logs/(?:pilot|main)-p2-plan-\d\d-[a-z0-9-]+-(?:result|transport|status|collector)\.jsonl", rel)
                 or re.fullmatch(r"(?:pilots|raw)/(?:pilot|main)-p2-plan-\d\d-[a-z0-9-]+/"
                                 r"(?:p2\.json|(?:checkpoints|client|target|witness|cilium|source/access|"
                                 r"watch-(?:policies|cnp|ccnp|pods|ata|ceps|deployments|replicasets))\.jsonl)",rel))
        check(valid, "fichier hors périmètre")
        f = self.base/rel
        check(f.resolve() == f and not f.is_symlink())
        if optional and rel not in self.index and not f.exists():
            return []
        check(rel in self.index and f.is_file(), "preuve absente du manifeste")
        data = f.read_bytes()
        check(sha(data) == self.index[rel], "empreinte discordante")
        if rel=="logs/attempts.jsonl":
            prefix = data[:PARENT_BYTES]
            check(prefix.endswith(b"\n") and sha(prefix)==PARENT_JOURNAL,
                  "préfixe historique du journal altéré")
            self.prefix_length = len(prefix.splitlines())
        return [json_value(line) for line in data.splitlines()]


class Aliases:
    def __init__(self, epoch):
        self.codes = defaultdict(dict)
        self.epoch = epoch

    def __call__(self, kind, value):
        if value is None:
            return None
        if kind == "I" and value == "127.0.0.1":
            return "loopback"
        table = self.codes[kind]
        i = table.setdefault(value, len(table)+1)
        return i if kind in ("identity","endpoint") else f"{kind}{i:06d}"

    def rel(self, x, domain="utc_ns"):
        return integer(x)-integer(self.epoch[domain]) if x is not None else None

    def span(self, pair):
        if pair is None:
            return None
        check(len(pair) == 2)
        return [self.rel(t) for t in pair]


def identities(alias, snapshot):
    out = {}
    for item in snapshot.get("pods",{}).get("items",[]):
        m, state = item["metadata"], item.get("status",{})
        role = label(m["labels"]["trg.io/role"], ROLES)
        check(role not in out, "rôle dupliqué")
        out[role] = dict(uid=alias("U",m.get("uid")), ip=alias("I",state.get("podIP")),
                         name=alias("P",m.get("name")), node=alias("N",item["spec"].get("nodeName")))
    return out


def probe(alias, x):
    o = dict(schema=label(x["schema"],("p2/1",)), flow=label(x["flow"],FLOWS),
             status=label(x["status"], STATES), event_id=alias("E",x["event_id"]),
             clock_id=alias("C",x["clock_id"]), node=alias("N",x["node"]),
             mono_clock=label(x["mono_clock"], ("clock_gettime(CLOCK_MONOTONIC)",)),
             step=label(x.get("step"), (None,"init","socket","bind","connect","send","headers","body")),
             error=alias("X",x.get("error")))
    for k in ("response_uid","observer_uid","dest_uid"):
        o[k] = alias("U", x.get(k))
    for k in ("source_ip","dest_ip"):
        o[k] = alias("I", x.get(k))
    for k in ("seq","source_port","dest_port","rc","http","utc_resolution_ns",
              "monotonic_resolution_ns","cpu_ns","timeout_ns","scheduling_lag_ns"):
        o[k] = integer(x[k]) if x.get(k) is not None else None
    for part in ("start","end"):
        for clock in ("mono_ns","utc_ns"):
            k = part+"_"+clock
            o[k] = alias.rel(x[k],clock)
    return o


def observation(alias, data, raw):
    if not raw:
        return None
    before = data.get("before",{}).get("ata",{}).get("items",[])
    ata = one(before) if before else None
    ref = ata["spec"]["artifactRef"] if ata else raw[0]["subject"]
    uid = ata["metadata"]["uid"] if ata else None
    reads, posts = [], []
    for x in raw:
        stmt = x["record"]["statement"]
        start, end = x["start"]["utc_ns"], x["end"]["utc_ns"]
        check(x["subject"] == stmt["subject"] and x["status"] == "OK" and not x["error"],
              "source non appariée")
        item = dict(event_id=alias("S",x["event_id"]), subject=alias("F",x["subject"]),
                    version=integer(stmt["version"]), state=label(stmt["status"],("trusted","revoked")),
                    payload=alias("Y",x["record"]["payload_sha256"]), start_ns=alias.rel(start),
                    end_ns=alias.rel(end), request_id=alias("Q",x.get("request_id")))
        if x["route"] == "revoke":
            check(x["method"] == "POST")
            item.update(issued_ns=alias.rel(utc_ns(stmt["issued_at"])),
                        committed_ns=alias.rel(utc_ns(x["record"]["server_committed_at"])))
            posts.append(item)
        else:
            check(x["route"] == "get" and x["method"] == "GET")
            reads.append(item)
    t0 = alias.span(data.get("t0"))
    horizon = alias.rel(data.get("after_ns"))
    bef = next((e for e in reads if e["state"] == "trusted" and (not t0 or e["end_ns"] < t0[0])), None)
    expected = "revoked" if data["meta"]["trial"]["arm"] == "quarantine" else "trusted"
    later = next((e for e in reads if t0 and horizon is not None and e["state"] == expected
                  and e["end_ns"] >= t0[0] and e["start_ns"] <= horizon), None)
    return dict(subject=alias("F",ref), ata_uid=alias("U",uid), before=bef, after=later, reads=reads,
                revoke=one(posts) if posts else None)


def statuses(alias, data):
    out = {}
    for phase in ("before","after","final"):
        snap = data.get(phase,{})
        for item in snap.get("ata",{}).get("items",[]):
            m, st = item["metadata"], item.get("status",{})
            out[phase] = dict(uid=alias("U",m["uid"]), subject=alias("F",item["spec"]["artifactRef"]),
                              state=label(st.get("trustState"), (None,"TRUSTED","REVOKED","DEGRADED","UNTRUSTED","UNKNOWN")),
                              action=label(st.get("currentEnforcementAction"),(None,"","quarantine","audit")),
                              generation=integer(m["generation"]),
                              observed=integer(st["observedGeneration"]) if "observedGeneration" in st else None)
    return out


def watch(alias, snap, data):
    """Project object transitions, preserving gaps, scope and preconditions for public checks."""
    result = {}
    for kind in ("policies","cnp","ccnp","pods","ata"):
        before = data.get("empty" if kind in ("policies","cnp","ccnp") else "before",{}).get(kind,{})
        expected = before.get("metadata",{}).get("resourceVersion")
        changes = []
        continuity = expected is not None
        through = None
        for part in snap("watch-"+kind+".jsonl"):
            continuity &= (part["rv"] == expected and part["rc"] == 0 and
                           part["start_ns"] <= part["end_ns"])
            through = alias.rel(part["end_ns"])
            for event in part["events"]:
                obj = event["object"]
                m = obj["metadata"]
                expected = m.get("resourceVersion")
                if event["type"] == "BOOKMARK":
                    continue
                changes.append(dict(type=label(event["type"],("ADDED","MODIFIED","DELETED","ERROR")),
                                    uid=alias("U",m.get("uid")), rv=alias("R",expected),
                                    through_ns=through, ip=alias("I",obj.get("status",{}).get("podIP")),
                                    namespace=alias("Z",m.get("namespace")),
                                    selected=m.get("labels",{}).get("trustgap.io/quarantined") == "true"))
        result[kind] = dict(through_ns=through, contiguous=bool(continuity and through is not None),
                            changes=changes)
    return result


def withdrawal(alias, data):
    d = data.get("deletion")
    if not d:
        return None
    pre = d.get("request",{}).get("preconditions",{})
    return dict(uid=alias("U",d.get("uid")), start_ns=alias.rel(d.get("start_ns")),
                end_ns=alias.rel(d.get("end_ns")), precondition_uid=alias("U",pre.get("uid")),
                precondition_rv=alias("R",pre.get("resourceVersion")))


def policy(alias, data, source, watches, actions):
    """Origin from the transport, with separate enforcement and source observations."""
    meta, after = data["meta"], data.get("after",{})
    active = after.get("policies",{}).get("items",[])
    prior = [alias("U",item["metadata"]["uid"]) for pos in ("empty","before") for item in
             data.get(pos,{}).get("policies",{}).get("items",[])]
    competing = sorted({alias("U",item["metadata"]["uid"]) for k in ("cnp","ccnp")
                        for pos in ("empty","before","after","final")
                        for item in data.get(pos,{}).get(k,{}).get("items",[])} |
                       {x["uid"] for k in ("cnp","ccnp") for x in watches[k]["changes"]})
    scope = dict(prior=prior,competing=competing,after=[alias("U",x["metadata"]["uid"]) for x in active],
                 final=[alias("U",x["metadata"]["uid"]) for x in data.get("final",{}).get("policies",{}).get("items",[])])
    if not active:
        return None, None, scope
    obj = active[0]
    m, spec = obj["metadata"], obj["spec"]
    uid = alias("U",m["uid"])
    competing = competing+[alias("U",x["metadata"]["uid"]) for x in active[1:]]
    namespace = meta["namespace"]
    route = "/apis/networking.k8s.io/v1/namespaces/"+namespace+"/networkpolicies"
    pod_path = "/api/v1/namespaces/"+namespace+"/pods/"+meta["target_name"]
    tr = actions("transport")
    creates = [r for r in tr if r["method"] == "POST" and r["path"] == route]
    create = creates[0] if len(creates) == 1 else None
    rid = create.get("reconcile_id") if create else None
    patches = [r for r in tr if r["method"] == "PATCH" and r["path"] == pod_path and
               r["code"] == 200 and not r["failed"] and rid and r["reconcile_id"] == rid]
    patch = patches[0] if len(patches) == 1 else None
    decisions = [r for r in actions("status") if r["phase"] == "decision" and rid and r["reconcile_id"] == rid]
    decision = decisions[0] if len(decisions) == 1 else None
    collectors = [r for r in actions("collector") if rid and r["reconcile_id"] == rid]
    collector = collectors[0] if len(collectors) == 1 else None
    def bounds(op):
        return alias.span([op["start_ns"],op["headers_ns"]]) if op else None
    posted = bounds(create)
    label_time = bounds(patch)
    created = alias.rel(utc_ns(m["creationTimestamp"]))
    window = [max(created,posted[0]),min(created+NS-1,posted[1])] if posted else None
    selected = [alias("U",x["metadata"]["uid"]) for x in after["pods"]["items"]
                if x["metadata"]["labels"].get("trustgap.io/quarantined") == "true"]
    matching = (spec.get("podSelector") == {"matchLabels":{"trustgap.io/quarantined":"true"}})
    def transitions(kind):
        return [v["uid"] for v in watches["policies"]["changes"] if v["type"] == kind]
    post_ok = bool(create and not create["failed"] and create["code"] == 201)
    read = source.get("after") if source else None
    chain = bool(collector and decision and patch and create and read and not collector["failed"] and
                 alias("Q",collector["request_id"]) == read["request_id"] and
                 alias("U",decision["uid"]) == source["ata_uid"] and decision["state"] == "REVOKED" and
                 decision["action"] == "quarantine" and collector["end_mono_ns"] <= decision["mono_ns"] <=
                 patch["start_clock_mono_ns"] <= patch["headers_clock_mono_ns"] <= create["start_clock_mono_ns"])
    def mono(op):
        return [alias.rel(op[k],"mono_ns") for k in ("start_clock_mono_ns","headers_clock_mono_ns")] if op else None
    chronology = dict(request_id=alias("Q",collector.get("request_id")) if collector else None,
                      collector_end_mono_ns=alias.rel(collector["end_mono_ns"],"mono_ns") if collector else None,
                      decision_mono_ns=alias.rel(decision["mono_ns"],"mono_ns") if decision else None,
                      label_mono_ns=mono(patch), post_mono_ns=mono(create),
                      ata_uid=alias("U",decision["uid"]) if decision else None,
                      state=label(decision["state"], ("TRUSTED","REVOKED","DEGRADED","UNTRUSTED")) if decision else None,
                      action=label(decision["action"],(None,"","quarantine","audit")) if decision else None)
    public = dict(uid=uid, rv=alias("R",m["resourceVersion"]), name=alias("P",m["name"]),
                  namespace=alias("Z",m["namespace"]), creation_ns=window, label_ns=label_time,
                  decision_ns=alias.rel(decision["utc_ns"]) if decision else None, post_ns=posted,
                  selected=selected, types=[label(k,("Ingress","Egress")) for k in spec.get("policyTypes",[])],
                  ingress=[alias("L",encode(x)) for x in spec.get("ingress",[])],
                  egress=[alias("L",encode(x)) for x in spec.get("egress",[])],
                  prior=prior, competing=competing, watch_added=transitions("ADDED"),
                  watch_deleted=transitions("DELETED"), selector_matches=matching,
                  post_ok=post_ok, source_chain=chain, chain=chronology, created_second_ns=created,
                  reconcile_id=alias("J",rid))
    return public, m, scope


def field(obj,key,default=None):
    k,*tail = key.split("_")
    return obj.get(key,obj.get(k+"".join(x.title() for x in tail),default))


def rule(alias, row, active):
    tags = {}
    for item in row.get("labels",row.get("Labels",[])):
        if isinstance(item,dict):
            if item.get("source") != "k8s":
                continue
            key, value = item["key"], item["value"]
        elif isinstance(item,str) and item.startswith("k8s:") and "=" in item:
            key,value = item[4:].split("=",1)
        else:
            continue
        if key.startswith("io.cilium.k8s.policy."):
            short = key.split(".")[-1]
            check(short not in tags)
            tags[short] = value
    def access(k):
        return tags.get("derived-from" if k == "kind" else k,row.get(k))
    expected = {**{k:active.get(k) for k in ("name","namespace","uid")},"kind":"NetworkPolicy"}
    consistent = all(row.get(k,v) == v and (access(k) == v or
                     (k == "uid" and "uid" not in tags)) for k,v in expected.items())
    return dict(uid=alias("U",access("uid")), namespace=alias("Z",access("namespace")),
                name=alias("P",access("name")), network_policy=access("kind") == "NetworkPolicy",
                consistent=consistent, tagged_uid="uid" in tags,
                default_deny=row.get("DefaultDeny") is True,
                ingress=row.get("Ingress") if type(row.get("Ingress")) is bool else None,
                scoped=bool(row.get("Node") or row.get("L3") or row.get("L4")))


def packet(a, raw, ids, meta, active, key, agent_ok):
    f = raw.get("flow",raw)
    src, dst = f["source"], f["destination"]
    ip = f.get("IP",f.get("ip"))
    tcp = f["l4"].get("TCP",f["l4"].get("tcp"))
    port = integer(field(tcp,"source_port"))
    ns = meta["namespace"]
    t = utc_ns(f["time"])
    node = field(f,"node_name",field(raw,"node_name","")).split("/")[-1]
    check(tcp and 0 < port < 65536 and integer(field(tcp,"destination_port"))==8080)
    check(not raw.get("time") or utc_ns(raw["time"])==t)
    explicit = []
    for endpoint, role, address in ((src,"client","source"),(dst,"target","destination")):
        ref = ids[role]
        uid = field(endpoint,"pod_uid")
        check(endpoint["namespace"]==ns and a("P",field(endpoint,"pod_name"))==ref["name"]
              and (not uid or a("U",uid)==ref["uid"]) and a("I",ip[address])==ref["ip"])
        explicit.append(uid is not None)
    check(a("N",node) == ids["target"]["node"])
    verdict = f["verdict"]
    if verdict not in ("DROPPED","FORWARDED"):
        return None
    raw_direction = field(f,"traffic_direction")
    direction = raw_direction if raw_direction in ("INGRESS","EGRESS") else "UNKNOWN"
    reason = "POLICY_DENIED" if field(f,"drop_reason_desc") == "POLICY_DENIED" else None
    rules = field(f,"ingress_denied_by",[])
    conflicting = bool(field(f,"egress_denied_by",[]))
    labels, uid = [], None
    ambiguous = not agent_ok
    if verdict == "DROPPED":
        ambiguous |= bool(not active or direction!="INGRESS" or not reason or
                          field(f,"drop_reason",133)!=133 or conflicting or len(rules)>1)
        if active and rules:
            try:
                labels = [rule(a,r,active) for r in rules]
                if len(labels)==1 and labels[0]["consistent"]:
                    if labels[0]["tagged_uid"]:
                        uid = labels[0]["uid"]
                else:
                    ambiguous = True
            except (TypeError,KeyError,ValueError,AttributeError):
                ambiguous = True
    identity = dst.get("identity")
    endpoint = dst.get("ID",dst.get("id"))
    return dict(event_id=a("H",key), time_ns=a.rel(t),source_uid=ids["client"]["uid"],
                dest_uid=ids["target"]["uid"],source_ip=a("I",ip["source"]),dest_ip=a("I",ip["destination"]),
                source_port=port,dest_port=8080,protocol="TCP",direction=direction,node=a("N",node),
                verdict=verdict,reason=reason,policy_uid=uid,ambiguous=ambiguous,
                source_uid_explicit=explicit[0],dest_uid_explicit=explicit[1],
                identity=a("identity",int(identity)) if identity is not None else None,
                endpoint=a("endpoint",int(endpoint)) if endpoint is not None else None,
                denied_rules=labels,conflicting_direction=conflicting)


def cilium(a, samples, meta, active, ids):
    realizations, seen, exported, repeats, conflicts = [], {}, {}, 0, set()
    n_events = refused = unsupported = missing = 0
    local = meta.get("cilium",{}).get("local",{})
    observed = []
    for sample in samples:
        agent_ok = bool(local and local.get("uid") == sample.get("agent")
                        and a("N",local["node"]) == ids.get("target",{}).get("node"))
        observed.append(dict(start_ns=a.rel(sample["start_ns"]),end_ns=a.rel(sample["end_ns"]),
                             hubble_end_ns=a.rel(sample.get("hubble_end_ns")),agent_ok=agent_ok,
                             errors=len(sample.get("errors",[])),flows=len(sample.get("flows",[]))))
        for raw in sample.get("flows",[]):
            n_events += 1
            try:
                f = raw.get("flow",raw)
                h = sha(encode(f).encode("utf-8"))
                key = f.get("uuid") or "sha256:"+h
                row = packet(a,raw,ids,meta,active,key,agent_ok)
                if row is None:
                    unsupported += 1
                    continue
                if key in seen:
                    if h == seen[key]:
                        repeats += 1
                    else:
                        conflicts.add(key)
                        exported[key]["ambiguous"] = True
                    continue
                seen[key] = h
                exported[key] = row
            except (KeyError,IndexError,ValueError,TypeError,AttributeError):
                refused += 1
    counts = dict(samples=len(samples),flows=n_events,packet_rejected=refused,unsupported=unsupported,
                  duplicates=repeats,uuid_conflicts=len(conflicts),realization_rejected=missing,
                  realized=len(realizations),events=len(exported))
    return list(exported.values()), realizations, observed, counts


def private(a, log, end, replayed):
    state = label(end.get("status"),("ok","censored","failed","invalid","pending"))
    detail = end.get("error")
    known = ("ValueError","RuntimeError","OSError","ConnectionError","TimeoutError","TypeError",
             "KeyError","AssertionError","interruption","FileNotFoundError","IndexError")
    error = detail if detail in known else ("other" if detail is not None else None)
    obj = dict(status=state,p2=None,causal=None,problems=[],visibility=None,error_type=error,replayed=replayed)
    if state in ("invalid","pending"):
        check(not replayed)
        return obj
    if not replayed:
        return obj
    r = one(log("result"))
    check(r["attempt"] == end["attempt"] and r["status"]==state and
          r["trial"]["trial"] == end["plan"]["trial"],"verdict sans correspondance")
    obj["p2"] = label(r["p2"],OUTCOMES)
    obj["causal"] = label(r["causal"],("confirmed","control","indeterminate"))
    names = ("no_hubble_flow","agent_changed","hubble_uuid_conflict","no_identifiable_rule",
             "negative_visibility")
    obj["problems"] = [s if s in names or re.fullmatch(
        r"(?:lifecycle|cep_lifecycle|signed_source):(?:TypeError|KeyError|ValueError|AttributeError|IndexError|OSError)",s)
        else "other" for s in r["problems"]]
    columns = ("rejected","duplicate","unsupported","independent_valid","independent_rejected","direct",
               "independent","forwarded","dropped","uuid_conflicts","collection_errors","samples","forwarded_probes")
    obj["visibility"] = {k:integer(r["visibility"][k]) for k in columns if k in r["visibility"]}
    report = r["report"]
    def hit(x):
        return None if not x else dict(event_id=a("E",x["event_id"]),
                                       elapsed_ns=list(map(integer,x["elapsed_ns"])))
    def streak(x):
        if not x:
            return None
        return dict(first=hit(x["first"]),confirmed=hit(x["confirmed"]),
                    events=[a("E",e) for e in x["events"]],
                    verdicts=[a("H",e) for e in x.get("verdicts",[])],
                    methods=[label(k,("independent","direct")) for k in x.get("methods",[])])
    recovery = report.get("recovery")
    obj["observations"] = dict(first_loss=hit(report["first_loss"]),
        first_attributed_failure=hit(report["first_attributed_failure"]),
        confirmation=streak(report["confirmation"]),attribution=streak(report["attribution"]),
        applied_by_ns=a.rel(report["applied_by_ns"]),
        recovery={k:hit(recovery.get(k)) for k in FLOWS} if recovery else None)
    return obj


def checkpoint(snap):
    full = snap("p2.json")
    if full:
        return one(full)
    data = {}
    for row in snap("checkpoints.jsonl"):
        if row["stage"]=="initial":
            data = row["data"]
        elif row["stage"]=="trigger":
            data["t0"] = row["t0"]
        elif row["stage"]=="after":
            data.update(after=row["snapshot"],after_ns=row["utc_ns"])
        elif row["stage"]=="withdrawn":
            data["deletion"] = row["deletion"]
    return data


def attempt(proof, start, end, replayed, index):
    name, stage = start["attempt"], start["stage"]
    check(re.fullmatch(r"(?:pilot|main)-p2-plan-\d\d-[a-z0-9-]+",name))
    scope = "pilots" if stage=="pilot" else "raw"
    def snap(file):
        return proof.read(f"{scope}/{name}/{file}",optional=True)
    def log(kind):
        return proof.read(f"logs/{name}-{kind}.jsonl",optional=True)
    if end['status']=='invalid' and end.get('error')=='JSONDecodeError':
        check(not replayed,'incident rejoué')
        return load_verifier(Path(__file__).with_name('incident.py')).project(proof,start,end,index)
    data = checkpoint(snap)
    meta = data.get("meta",{})
    if meta:
        check(meta["trial"]==start["plan"] and meta["campaign"]==start["campaign"] and
              meta["attempt"]==name and meta["namespace"]==start["namespace"],"métadonnées discordantes")
    if replayed:
        check(meta and data.get("t0") and data.get("after_ns") and data.get("stop_ns") and
              "final" in data, "preuve primaire manquante")
    anchor = meta.get("epoch")
    a = Aliases(anchor or start)
    ids = identities(a,data.get("before",{}))
    probes = []
    for role in ROLES:
        for x in snap(role+".jsonl"):
            check(x["campaign"] == start["campaign"] and x["attempt"] == name)
            probes.append(probe(a,x))
    raw = snap("source/access.jsonl")
    check(all(x["campaign"] == start["campaign"] and x["attempt"] == name for x in raw))
    source = observation(a,data,raw) if data else None
    watches = watch(a,snap,data)
    active, m, scope_info = policy(a,data,source,watches,log) if meta else (None,None,None)
    events, realized, samples, counts = cilium(a,snap("cilium.jsonl"),meta,m,ids)
    row=dict(id=f"A{index:06d}", stage=stage,trial=integer(start["plan"]["trial"]),
                private=private(a,log,end,replayed),namespace=a("Z",start["namespace"]),
                clock_id=a("C",meta.get("clock_id")),epoch=dict(utc_ns=0,mono_ns=0) if anchor else None,
                identities=ids,probes=probes,t0=a.span(data.get("t0")),after_ns=a.rel(data.get("after_ns")),
                stop_ns=a.rel(data.get("stop_ns")),source=source,ata=statuses(a,data),
                policy=active,deletion=withdrawal(a,data),events=events,realizations=realized,
                watches=watches,policy_scope=scope_info,observation_counts=counts,samples=samples,
                identities_after=identities(a,data.get("after",{})),identities_final=identities(a,data.get("final",{})),
                agent_unchanged=(meta.get("cilium")==data["agent_final"]) if "agent_final" in data else None)


    base=Path(__file__).resolve().parent
    projector=load_verifier(base/"liaison/projeter.py")
    validator=load_verifier(base/"liaison/verifier.py")
    objects=data.get("after",{}).get("policies",{}).get("items",[])
    active_obj=one(objects) if active else None
    row["liaison"]=projector.projeter(a,snap("cilium.jsonl"),meta,active_obj,ids,events=events,before=data.get('before'))
    row["realizations"]=validator.realiser(row)
    counts["realized"]=len(row["realizations"])
    counts["realization_rejected"]=len(samples)-counts["realized"] if active else 0
    if data.get("stop_ns") is not None:
        row["cep_chain"]=project_watch(a,data,snap("watch-ceps.jsonl"))
        if end["status"]!="invalid":
            sw=load_verifier(base/"segments25.py")
            row["segments25"]=sw.project(a,data,snap,proof,scope+'/'+name+'/')
    return row


def project_watch(a,data,events):
    def item(obj):
        m=obj["metadata"]
        s=obj["status"]
        return dict(name=a("P",m["name"]),namespace=a("Z",m["namespace"]),uid=a("U",m["uid"]),deleting=bool(m.get("deletionTimestamp")),
              attachment=a("K",s["external-identifiers"]["cni-attachment-id"]),endpoint=a("endpoint",s["id"]),
              host=a("D",s["networking"]["node"]),ips=[a("I",x["ipv4"])for x in s["networking"]["addressing"] if x.get("ipv4")],
              owners=[dict(name=a("P",x["name"]),uid=a("U",x["uid"]),pod=x["kind"]=="Pod")for x in m["ownerReferences"]])
    def listing(d):
        check(not d["metadata"].get("continue"))
        return dict(rv=a("R",d["metadata"]["resourceVersion"]),items=list(map(item,d["items"])))
    seq=[]
    for part in events:
        projected=[]
        for e in part["events"]:
            obj=e["object"]
            projected.append(dict(change=label(e["type"],("ADDED","MODIFIED","BOOKMARK","DELETED")),rv=a("R",obj["metadata"]["resourceVersion"]),
                                  item=None if e["type"]=="BOOKMARK" else item(obj)))
        seq.append(dict(start_ns=a.rel(part["start_ns"]),end_ns=a.rel(part["end_ns"]),rc=integer(part["rc"]),rv=a("R",part["rv"]),events=projected))
    return dict(before=listing(data["cep_before"]),watch=seq,after=listing(data["cep_final"]))


def load_verifier(path):
    check(path.is_file() and not path.is_symlink(),"vérificateur P2 absent")
    spec = importlib.util.spec_from_file_location("public_"+path.stem,path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frozen(protocol, public_root):
    check(not protocol.is_symlink() and protocol.name=="protocol.yaml")
    data = protocol.read_bytes()
    pin = sha(data)
    doc=json_value(data)
    phase=doc["amendment"]["phase"]
    check(phase in ("instrument","acquisition") and doc["campaign"]==CAMPAIGN and doc["version"]=="2.5-kind"
          and doc["previous_protocol_sha256"]=="2fd05c481bd178bfac200991c5d4d2dbd5d70f70d259ca8aeefeea6895600f87"
          and pin==(public_root/"phase"/phase/"pin.sha256").read_text().strip() and doc["parent_journal_sha256"]==PARENT_JOURNAL,
          "protocole 2.5 non autorisé")
    return doc,pin


def projected(protocol, snapshot, public_root=None):
    if public_root is None:
        public_root = Path(__file__).resolve().parents[1]
    protocol,pin = frozen(protocol,public_root)
    proof = Evidence(snapshot)
    full = protocol["p2"]
    plan = [{k:x[k] for k in ("experiment","trial","block","arm","placement")} for x in full]
    check(len(plan)==40 and [p["trial"] for p in plan]==list(range(1,41)))
    boot = proof.read("inventory/p2-bootstrap.jsonl")
    check(any(r["stage"]=="install" and r["campaign"]==protocol["campaign"] and r["lane"]=="p2" for r in boot)
          and any(r["stage"]=="complete" for r in boot),"préparation P2 non établie")
    ledger = proof.read("logs/attempts.jsonl")
    historical = ledger[:proof.prefix_length]
    additions = ledger[proof.prefix_length:]
    check(not additions or pin!=VERSION, "ajout de tentative sous un ancien protocole")
    legacy = [r for r in historical if r["tag"]=="start" and r["plan"].get("exp")=="p2"]
    check(len(legacy)==3 and legacy[2]["protocol"]==protocol["previous_protocol_sha256"] and legacy[1]["protocol"]=="4dd0be4577c777a4eb1dd95a743eb2d54b43efa9a6f60afd3d2dba35f72a9d69" and legacy[0]["protocol"]==VERSION and legacy[0]["stage"]=="pilot"
          and legacy[0]["plan"]["trial"]==1, "pilote historique non retrouvé")
    check(all(r["campaign"]==CAMPAIGN and r["tag"] in
              ("start","owned","end","clean","replayed","incident") for r in additions),
          "extension du journal hors campagne")
    phase=protocol["amendment"]["phase"]
    check(all(r["phase"]==phase and r["version"]=="2.5-kind" for r in additions))
    ledger=additions
    starts = [r for r in additions if r["tag"]=="start"]
    unique = set()
    for i,r in enumerate(starts):
        check(r["attempt"] not in unique and r["protocol"]==pin
              and r["campaign"]==protocol["campaign"]
              and r["lane"]=="p2" and r["stage"] in ("pilot","main")
              and r["plan"] in full and r["plan"]["id"]==r["trial"]
              and (r["stage"]!="pilot" or r["plan"]["trial"] in (1,4)), "départ hors plan")
        unique.add(r["attempt"])
    check(all(r["attempt"] in unique for r in ledger if r["tag"]=="end" and r["plan"].get("exp")=="p2"))
    output = []
    accepted = set()
    previous = {}
    aliases = {}
    for index,start in enumerate(starts,1):
        key = start["stage"],start["trial"]
        last = previous.get(key)
        check(key not in accepted and start.get("retry_of")==last,"réessai ou précurseur interdit")
        block = [r for r in ledger if r.get("attempt")==start["attempt"]]
        terminal = [r for r in block if r["tag"]=="end"]
        end = one(terminal) if terminal else dict(status="pending")
        if terminal:
            check(block.index(start)<block.index(end) and
                  all(start[k]==end[k] for k in ("stage","trial","campaign","lane","plan","namespace","protocol")))
        marks = [r for r in block if r["tag"]=="replayed"]
        check(terminal and end["status"] in ("ok","censored","failed","invalid")
              and len(marks)==int(end["status"]!="invalid"),"clôture ou marque de rejeu ambiguë")
        for mark in marks:
            check(terminal and block.index(end)<block.index(mark) and
                  all(mark[k]==start[k] for k in ("stage","trial","campaign","lane")))
        if marks:
            accepted.add(key)
        projected_row = attempt(proof,start,end,bool(marks),index)
        projected_row.update(phase=phase,version=protocol["version"])
        projected_row["origin"] = dict(campaign=start["campaign"],version=protocol["version"],
                                           stage=start["stage"],trial=start["plan"]["trial"],
                                           retry_of=aliases[last] if last else None)
        aliases[start["attempt"]] = projected_row["id"]
        previous[key] = start["attempt"]
        output.append(projected_row)
    verifier = load_verifier(public_root/"analyse/flux/replay.py")
    try:
        verifier.reconcile(plan, output,instrument=phase=="instrument")
    except verifier.Invalid as exc:
        raise ValueError("preuves publiques ou admission P2 discordantes") from exc
    return plan,output


def write(protocol, snapshot, dest, public_root=None):
    check(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir(),"destination neuve requise")
    plan,attempts = projected(protocol,snapshot,public_root)
    payloads = {k:"".join(encode(r)+"\n" for r in rows) for k,rows in
                (("plan",plan),("attempts",attempts))}
    for data in payloads.values():
        check(not re.search(r"(?i)(?:\b\d{1,3}(?:\.\d{1,3}){3}\b|[/\\](?:home|mnt|users)[/\\]|"
                            r"sha256:|[0-9a-f]{24,}|https?://|bearer\s|private key|p2-plan-|"
                            r"signing_key|signature_b64|kubeconfig|\.local\b|\.azurecr\.io)",data),
              "valeur non publiable")
    dest.mkdir(mode=0o700)
    for name,payload in payloads.items():
        with (dest/(name+".jsonl")).open("x",encoding="utf-8") as stream:
            stream.write(payload)
    print(encode(dict(planned=len(plan),attempts=len(attempts),statuses=dict(Counter(
        a["private"]["status"] for a in attempts)),probes=sum(len(a["probes"]) for a in attempts))))


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("PROTOCOL","SNAPSHOT","DEST"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--public-root", type=Path, help="copie publique contenant analyse/lineage.py")
    args = parser.parse_args()
    try:
        write(args.PROTOCOL,args.SNAPSHOT,args.DEST,args.public_root)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError) as exc:
        # Do not echo file names, raw values, protocol objects or private identifiers.
        parser.exit(1, f"Extraction P2 arrêtée ({type(exc).__name__}). Contrôler le protocole et les preuves locales.\n")

