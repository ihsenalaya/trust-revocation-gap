"""Projection sans secret et vérification autonome des observations de l’instrument 2.5."""
from pathlib import Path
import collections
import copy
import csv
import hashlib
import json
import re
import sys

KEYS = ("pods","deployments","replicasets","ceps","policies","ata","cnp","ccnp")
MODES = ("fin","persistance","rupture")
KINDS = dict(pods="Pod",deployments="Deployment",replicasets="ReplicaSet",ceps="CiliumEndpoint",
             policies="NetworkPolicy",ata="ArtifactTrustAssessment",cnp="CiliumNetworkPolicy",
             ccnp="CiliumClusterwideNetworkPolicy")
NS=10**9
MARK="trg.watch/diagnostic"
INERT="trg.watch/never"


D01_PROGRAM="13cf929b3414685ad15cde7f506b0399c8de3ad83153b45b3296d17649e1a558"
D01_MANIFEST="085790f5215e799147aa7af2d0b949b3a48261e5990fd68e659afcebaf80823b"
D01_PUBLIC="645dc62312065429927758817af9ab8028d41e3251ed47f219321f4415cd1119"


def version(doc):
    if doc["program"]==D01_PROGRAM or doc.get("run")=="d01":
        need(doc.get("run")=="d01" and doc["manifest"]==D01_MANIFEST and
             doc["program"]==D01_PROGRAM==sha(Path(__file__).parent/"d01/instrument25.py"),
             "preuve historique D01")
        return "d01"
    if doc.get("run") or doc["program"]==sha(Path(__file__).with_name("instrument25.py")):
        need(doc.get("run")=="d02" and doc["program"]==sha(Path(__file__).with_name("instrument25.py")),
             "version D02")
        return "d02"
    return "v1"


def need(ok,why):
    if not ok:
        raise ValueError(why)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    need(path.is_file() and not path.is_symlink(),"fichier absent")
    return json.loads(path.read_bytes())


def rows(path):
    data=path.read_bytes()
    need(data.endswith(b"\n"),"dernier segment incomplet")
    return list(map(json.loads,data.splitlines()))


def uid(obj):
    return obj["metadata"]["uid"]


def project(root):
    root=root.resolve(strict=True)
    index=read(root/"files.json")
    need(index=={f.relative_to(root).as_posix():sha(f) for f in root.rglob("*")
                 if f.is_file() and f!=root/"files.json" and f.resolve()==f},"empreinte privée")
    start,end=read(root/"start.json"),read(root/"end.json")
    run="d01" if start["program"]==D01_PROGRAM else "d02"
    version(dict(run=run,program=start["program"],manifest=sha(root/"files.json")))
    need(start["phase"]=="instrument" and start["version"]=="2.5-kind"
         and start["journal"]==end["journal"],"version du diagnostic")
    ns=read(root/"namespace.json")
    name=ns["metadata"]["name"]
    token=ns["metadata"]["labels"][MARK]
    need(name=="trg-diag-"+token and uid(ns) and ns["metadata"]["labels"]["trg.campaign/id"]==
         "trg-kind-20261228t1329z-3b4e2d1","propriété de la cible")
    cleanup=read(root/"cleanup.json")
    need(cleanup["removed"] is True and cleanup["uid"]==uid(ns),"retrait non relié")
    objects=read(root/"objects.json")
    server,client=(objects["pods"][x] for x in ("server","client"))
    dep,rs=objects["deployment"],objects["rs"]
    need(rs["metadata"]["ownerReferences"][0]["uid"]==uid(dep) and
         server["metadata"]["ownerReferences"][0]["uid"]==uid(rs),"chaîne de propriété")
    expected={"pods":[server,client],"deployments":[dep],"replicasets":[rs],"ceps":objects["ceps"]}
    need(len(expected["ceps"])==2 and
         {x["metadata"]["ownerReferences"][0]["uid"] for x in objects["ceps"]}=={uid(client),uid(server)},
         "propriétaires CEP")
    need(server["spec"]["nodeName"]!=client["spec"]["nodeName"],"placement HTTP")
    for item in (server,client):
        [co]=item["spec"]["containers"]
        need(co["image"]==start["image"] and co["imagePullPolicy"]=="Never"
             and item["spec"]["automountServiceAccountToken"] is False,"image ou jeton")
    aliases=collections.defaultdict(dict)
    def alias(prefix,x):
        need(type(x) is str and x,"identifiant absent")
        d=aliases[prefix]
        return d.setdefault(x,prefix+str(len(d)+1))
    signature={key:sorted(alias("U",uid(x)) for x in lst) for key,lst in expected.items()}
    def clean(key,obj,policy):
        meta=obj["metadata"]
        need(meta.get("namespace")==name and obj.get("kind",KINDS[key])==KINDS[key],"objet hors périmètre")
        labels=meta.get("labels",{})
        if key in ("pods","deployments","replicasets","policies"):
            need(labels.get(MARK)==token and INERT not in labels,"étiquette étrangère ou sélection")
        if key=="policies":
            need(policy and obj["spec"]==policy["created"]["spec"]
                 and uid(obj)==policy["delete_uid"],"politique concurrente")
        return alias("U",uid(obj))
    origin=read(root/"fin/timing.json")["start_ns"]-NS
    def times(data):
        return {k:v-origin if k.endswith("_ns") else v for k,v in data.items()}
    cycles=[]
    for mode in MODES:
        folder=root/mode
        meta=read(folder/"timing.json")
        need(meta["mode"]==mode,"mode")
        initial=read(folder/"initial.json")
        final=read(folder/"final.json")
        verdicts=read(folder/"verification.json")
        policy=meta.get("policy")
        case=dict(mode=mode,boundary=meta["boundary"]-origin,signal=meta["signal"]-origin,
                  joined=meta["joined"]-origin,start=meta["start_ns"]-origin,gate=times(meta["gate"]),
                  cut=times(meta["cut"]),streams={})
        if policy:
            created,patched=policy["created"],policy["patched"]
            need(uid(created)==uid(patched)==policy["delete_uid"] and
                 created["spec"]==patched["spec"]==dict(policyTypes=["Ingress"],podSelector=dict(matchLabels={INERT:token}))
                 and created["metadata"]["name"]=="inert-"+mode and
                 patched["metadata"]["labels"]["trg.watch/step"]=="patched","sélecteur ou patch")
            case["policy"]=dict(times({k:v for k,v in policy.items() if k.endswith("_ns")}),
                                uid=alias("U",uid(created)),created=alias("R",created["metadata"]["resourceVersion"]),
                                patched=alias("R",patched["metadata"]["resourceVersion"]))
        for key in KEYS:
            path=folder/("watch-"+key+".jsonl")
            need(sha(path)==verdicts[key]["sha256"],"empreinte du watch")
            obj=dict(initial=alias("R",initial[key]["metadata"]["resourceVersion"]),
                     reported=verdicts[key].get("margin_ns"),parts=[])
            for label,listing in (("before",initial[key]),("after",final[key])):
                need(not listing["metadata"].get("continue"),"liste tronquée")
                obj[label]=sorted(clean(key,x,policy) for x in listing["items"])
            for p in rows(path):
                part=dict(seq=p["seq"],rv=alias("R",p["rv"]),rc=p["rc"],duration=p["duration_ns"],
                          start=p["start_ns"]-origin,end=p["end_ns"]-origin,final=p["final"],
                          signal=None if p["signal_ns"] is None else p["signal_ns"]-origin,
                          error=p.get("error"),events=[])
                for ev in p["events"]:
                    kind=ev["type"]
                    target=ev["object"]
                    if kind=="ERROR":
                        part["events"].append(dict(kind=kind))
                        continue
                    event=dict(kind=kind,rv=alias("R",target["metadata"]["resourceVersion"]))
                    if kind!="BOOKMARK":
                        event.update(uid=clean(key,target,policy),
                                     patched=target["metadata"].get("labels",{}).get("trg.watch/step")=="patched")
                    part["events"].append(event)
                obj["parts"].append(part)
            case["streams"][key]=obj
        cycles.append(case)
    http=[]
    for item in rows(root/"traffic.jsonl"):
        need(item["client"]==uid(client),"client HTTP")
        if item.get("code")==200:
            need(item["server"]==uid(server),"réponse étrangère")
        http.append(dict(seq=item["seq"],start=item["start_ns"]-origin,end=item["end_ns"]-origin,
                         ok=item.get("code")==200 and item.get("server")==uid(server)))
    return dict(schema="diagnostic-watch/1",run=run,protocol=start["protocol"],program=start["program"],
                watch=start["watch"],live=start["live"],image=start["image"].split("@")[-1],
                journal_before=start["journal"],journal_after=end["journal"],agents=end["agent_unchanged"],
                client=alias("U",uid(client)),server=alias("U",uid(server)),objects=signature,
                removed=cleanup["removed"],preflight=end["preflight"],manifest=sha(root/"files.json"),
                cycles=cycles,http=http)


def check_stream(case,key,stream,expected):
    interrupted=case["mode"]=="rupture" and key=="policies"
    begin=[] if case["mode"]=="fin" else expected
    need(stream["before"]==begin and stream["after"]==expected,"instantanés")
    active=set(begin)
    rv=stream["initial"]
    seen=set()
    parts=stream["parts"]
    need(parts and re.fullmatch(r"R[1-9]\d*",rv),"départ du watch")
    events=[]
    through=case["start"]
    for i,part in enumerate(parts):
        last=i==len(parts)-1
        need(part["seq"]==i and part["rv"]==rv and through<=part["start"]<part["end"]<=case["joined"],
             "ordre ou chaîne RV")
        through=part["end"]
        if interrupted and last:
            need(not part["final"] and part["rc"]!=0 and part["error"] and part["signal"] is None
                 and part["start"]<=case["cut"]["connected_ns"]<=case["cut"]["shutdown_ns"]<=through<=case["signal"],
                 "rupture non conservée")
        else:
            need(part["rc"]==0 and part["error"] is None and 4*NS<=part["duration"]<=12*NS
                 and abs(part["end"]-part["start"]-part["duration"])<=5_000_000,"durée ou sortie")
            need(part["final"] is last and part["signal"]==(case["signal"] if last else None),
                 "segment final")
            if last:
                need(part["start"]>=case["signal"] and through>case["boundary"],"couverture finale")
        for e in part["events"]:
            typ=e["kind"]
            need(typ in ("BOOKMARK","ADDED","MODIFIED","DELETED") and re.fullmatch(r"R[1-9]\d*",e["rv"]),
                 "type ou RV de l’événement")
            rv=e["rv"]
            if typ=="BOOKMARK":
                continue
            uid=e["uid"]
            need((uid,rv) not in seen and re.fullmatch(r"U[1-9]\d*",uid),"doublon ou UID")
            seen.add((uid,rv))
            if key=="policies":
                need(not interrupted and uid==case["policy"]["uid"],"politique étrangère")
            else:
                need(uid in expected,"objet étranger")
            need((typ=="ADDED")== (uid not in active),"transition impossible")
            if typ=="ADDED":
                active.add(uid)
            if typ=="DELETED":
                active.remove(uid)
            events.append(e)
    need(active==set(expected),"état terminal discordant")
    if key=="policies" and not interrupted:
        need(len(events)>=3 and events[0]["kind"]=="ADDED" and events[0]["rv"]==case["policy"]["created"]
             and events[-1]["kind"]=="DELETED" and sum(e["kind"]=="ADDED" for e in events)==1
             and any(e["kind"]=="MODIFIED" and e["patched"] and e["rv"]==case["policy"]["patched"]
                     for e in events),"cycle de la politique")
    margin=None if interrupted else through-case["boundary"]
    need(margin==stream["reported"],"écart de rejeu")
    return dict(mode=case["mode"],flux=key,segments=len(parts),evenements=len(events),
                debut_final_ns=None if interrupted else parts[-1]["start"]-case["signal"],
                marge_ns=margin,issue="rupture_rejetee" if interrupted else "couvert")


def verify(doc,*,retain=False):
    run=version(doc)
    need(not retain or run=='d01','seul D01 peut être conservé sans acceptation')
    need(doc["schema"]=="diagnostic-watch/1" and doc["agents"] is True and doc["removed"] is True
         and doc["preflight"] is True and doc["journal_before"]==doc["journal_after"],"contrôle d’isolement")
    need(all(re.fullmatch(r"[a-f0-9]{64}",doc[k]) for k in
             ("protocol","program","watch","live","manifest","journal_before")) and
         re.fullmatch(r"sha256:[a-f0-9]{64}",doc["image"]),"empreintes")
    objs=doc["objects"]
    need({k:len(v) for k,v in objs.items()}==dict(pods=2,deployments=1,replicasets=1,ceps=2)
         and sorted((doc["client"],doc["server"]))==objs["pods"]
         and len({u for v in objs.values() for u in v})==6,"objets de diagnostic")
    ns_end=0
    for i,r in enumerate(doc["http"]):
        need(r["seq"]==i and ns_end<=r["start"]<=r["end"] and type(r["ok"]) is bool,"ordre HTTP")
        ns_end=r["end"]
    need([c["mode"] for c in doc["cycles"]]==list(MODES),"scénarios")
    records=[]
    effects=[]
    previous=0
    for case in doc["cycles"]:
        need(set(case["streams"])==set(KEYS) and
             previous<=case["start"]<case["boundary"]<=case["signal"]<=case["joined"]<=case["signal"]+30*NS,
             "borne ou jointure")
        previous=case["joined"]
        for key in KEYS:
            records.append(check_stream(case,key,case["streams"][key],objs.get(key,[])))
        signal=case["signal"]
        mode=case["mode"]
        if mode=="rupture":
            need(case["cut"]["status"]==200 and not case["gate"] and "policy" not in case,"coupure non confirmée")
            continue
        p=case["policy"]
        g=case["gate"]
        parts=case["streams"]["policies"]["parts"]
        need(not case["cut"] and len(parts)>=2 and g["seq"]==len(parts)-2 and
             g["end_ns"]==parts[-2]["end"]<=g["enter_ns"]<=g["gate_ns"]<=case["boundary"]
             <=signal<=g["release_ns"]<=g["exit_ns"]<=parts[-1]["start"],"signal hors du crochet")
        if mode=="fin":
            need(g["enter_ns"]<=g["durable_ns"]<=g["gate_ns"],"fin non persistée")
        else:
            need(g["release_ns"]<=g["durable_ns"]<=g["exit_ns"],"signal hors persistance")
        need(case["start"]<p["first_ns"]<=p["start_ns"]<p["stop_ns"]<=p["removed_ns"]<=g["gate_ns"],
             "ordre de la politique")
        def success(a,b):
            return sum(r["ok"] and a<=r["start"]<=r["end"]<=b for r in doc["http"])
        stats=dict(mode=mode,fin_vers_signal_ns=signal-g["end_ns"],
                   signal_moins_persistance_ns=signal-g["durable_ns"],
                   http_avant=success(case["start"],p["first_ns"]),
                   http_pendant=success(p["start_ns"],p["stop_ns"]),
                   http_apres=success(p["removed_ns"],case["joined"]),
                   http_apres_signal=success(signal,case["joined"]))
        counts={k:v for k,v in stats.items() if k.startswith("http_")}
        if retain and mode=="fin":
            need(counts.pop("http_avant")==0,"D01 ne doit pas être requalifié")
        need(min(counts.values())>0,"trafic HTTP insuffisant")
        if run=="d02":
            before=[r for r in doc["http"] if case["start"]<=r["start"]<=r["end"]<=p["first_ns"]]
            need(len(before)>=5 and all(r["ok"] for r in before[-5:]),
                 "cinq GET consécutifs avant création requis")
            stats["cinq_derniers_valides"]=True
        effects.append(stats)
    return records,effects


def negatives(doc,*,retain=False):
    tests={}
    def mutation(name,change):
        altered=copy.deepcopy(doc)
        case=altered["cycles"][0]
        change(case,case["streams"]["policies"]["parts"])
        try:
            verify(altered,retain=retain)
        except (ValueError,TypeError,KeyError,IndexError):
            tests[name]="rejet"
        else:
            raise ValueError("contrôle négatif accepté")
    mutation("flux_omis",lambda c,p:c["streams"].pop("ceps"))
    mutation("segment_final_omis",lambda c,p:p.pop())
    mutation("debut_avant_signal",lambda c,p:p[-1].update(start=c["signal"]-1))
    mutation("marqueur_absent",lambda c,p:p[-1].update(final=False))
    mutation("numero_rompu",lambda c,p:p[-1].update(seq=99))
    mutation("rv_etrangere",lambda c,p:p[-1].update(rv="R9999999"))
    mutation("fin_trop_courte",lambda c,p:p[-1].update(duration=4*NS-1))
    mutation("erreur_410",lambda c,p:p[-1]["events"].append(dict(kind="ERROR",code=410)))
    mutation("sortie_non_nulle",lambda c,p:p[-1].update(rc=1,error="IncompleteRead"))
    mutation("uid_politique_etranger",lambda c,p:c["policy"].update(uid="U9999999"))
    mutation("hors_delai",lambda c,p:c.update(joined=c["signal"]+30*NS+1))
    return tests


def render(doc,dest):
    run=version(doc)
    retain=run=="d01"
    if retain:
        canonical=json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        need(hashlib.sha256(canonical).hexdigest()==D01_PUBLIC,"observations D01 modifiées")
    records,stats=verify(doc,retain=retain)
    tests=negatives(doc,retain=retain)
    valid=[r["marge_ns"] for r in records if r["issue"]=="couvert"]
    summary=dict(run=run,program_sha256=doc["program"],manifest_sha256=doc["manifest"],
                 accepted=run=="d02",status={"d01":"refused","d02":"accepted","v1":"unversioned"}[run],
                 reason="fin.http_avant=0" if retain else None,
                 positive_streams=sum(r["mode"]!="rupture" for r in records),
                 unaffected_streams=sum(r["mode"]=="rupture" and r["issue"]=="couvert" for r in records),
                 interrupted=sum(r["issue"]=="rupture_rejetee" for r in records),
                 min_margin_ns=min(valid),http_requests=len(doc["http"]),http_ok=sum(r["ok"] for r in doc["http"]),
                 controls=tests,namespace_removed=doc["removed"],journal_unchanged=True,scientific_trials=0)
    dest.mkdir(exist_ok=False)
    for name,obj in (("observations.json",doc),("resume.json",summary)):
        (dest/name).write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+"\n",encoding="utf-8")
    for name,data in (("flux.csv",records),("signaux.csv",stats),("http.csv",doc["http"])):
        with (dest/name).open("x",encoding="utf-8",newline="") as stream:
            out=csv.DictWriter(stream,fieldnames=data[0].keys(),lineterminator="\n")
            out.writeheader()
            out.writerows(data)
    if run=="v1":
        return 3
    if retain:
        print("D01 conservé et refusé. Aucun GET réussi avant la première politique.",flush=True)
        return 2
    print("Diagnostic vérifié, 16 flux positifs, 1 rupture et 7 flux préservés.",flush=True)
    return 0


def main(args):
    need(len(args)==3 and args[0] in ("--prive","--public"),"arguments")
    source=Path(args[1])
    doc=project(source) if args[0]=="--prive" else read(source)
    return render(doc,Path(args[2]))


if __name__=="__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        reason=str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-zA-ZÀ-ÿ0-9 ’_-]{1,80}",str(exc)) else type(exc).__name__
        sys.exit("Diagnostic incohérent — "+reason)

