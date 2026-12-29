"""Vérification du journal projeté RQ1. Aucun import du collecteur ni accès en ligne."""
from collections import Counter
import json
from pathlib import Path
import re
import commun as c
from commun import require as need

REQUEST=set("seq source month ids utc end_utc code state quota_stop sha256 octets items".split())
KEYS={
    "ghsa":set("ghsa cve ambiguous reviewed reviewed_at published modified withdrawn".split()),
    "nvd":set("cve rejected published modified withdrawn".split()),
    "osv":set("cve published modified withdrawn".split())
}
CODES={"non_demande","transport","http","absent","limite_taille","format","ok"}
HEX=re.compile("[a-f0-9]{64}")
PREFIX="0761f43845f6c744e8f45ba4505413a183fb3768ec9fc8f8eb1f35e372196f2a"
SELECTION="93bca09de1603c14c6d991286cffa354f329994da71b76bf1cf48c4888b5358d"
MIN=1200*1024**2
COUNT=39


def unique(pairs):
    need(len(dict(pairs))==len(pairs),"clé JSON dupliquée")
    return dict(pairs)


def load(body):
    return json.loads(body,object_pairs_hook=unique)


def check_timestamp(x,source):
    if x not in (None,"invalide"):
        c.parse(x,source)


def check_item(x,source):
    need(type(x) is dict and set(x)==KEYS[source],"champs de projection")
    need(x["cve"] is None or c.valid_id(x["cve"],c.CVE),"format CVE")
    if source=="ghsa":
        need(x["ghsa"] is None or c.valid_id(x["ghsa"],c.GHSA),"format GHSA")
        need(type(x["ambiguous"]) is bool and type(x["reviewed"]) is bool,"type GHSA")
        check_timestamp(x["reviewed_at"],source)
    if source=="nvd":
        need(type(x["rejected"]) is bool and x["withdrawn"] is None,"type NVD")
    for k in ("published","modified","withdrawn"):
        check_timestamp(x[k],source)


def check_request(row, expected, index, stop, counts, errors, prior, limits):
    source,month,ids=expected
    need(set(row)==REQUEST and row["seq"]==index and type(row["seq"]) is int,
         "ordre ou champs HTTP")
    need((row["source"],row["month"],row["ids"])==expected,"requête hors sélection")
    state,code=row["state"],row["code"]
    need(state in CODES and type(row["quota_stop"]) is bool and type(row["items"]) is list,
         "réponse non projetée")
    if source in stop:
        need(state=="non_demande" and not row["items"] and not row["quota_stop"]
             and all(row[k] is None for k in ("utc","end_utc","code","sha256","octets")),
             "requête après arrêt")
        return
    need(state!="non_demande","requête omise")
    counts[source]+=1
    begin=c.parse(row["utc"],"local")[0]
    end=c.parse(row["end_utc"],"local")[0]
    need(end>=begin,"horloge locale non ordonnée")
    if source in prior:
        # L'attente effective est réalisée par sleep. Le contrôle des dates UTC
        # tolère 10 ms pour la lecture des bornes et les corrections d'horloge.
        need(begin-prior[source]>=limits["seconds_between_requests"][source]*c.NS-10_000_000,
             "délai entre appels anormal")
    prior[source]=end
    need((code is None and state=="transport") or (type(code) is int and 100<=code<600),
         "code HTTP")
    if state in ("transport","limite_taille"):
        need(row["sha256"] is None and row["octets"] is None,"empreinte sur réponse incomplète")
    else:
        need(HEX.fullmatch(row["sha256"]) and type(row["octets"]) is int
             and 0<=row["octets"]<=limits["maximum_bytes"],"métadonnées HTTP")
        if state in ("ok","format"):
            need(code==200,"succès sans réponse exploitable")
        elif source=="osv" and code==404:
            need(state=="absent","absence OSV")
        else:
            need(code!=200 and state=="http","erreur de protocole")
    need((state=="ok" or not row["items"]) and len(row["items"])<=dict(ghsa=100,nvd=20,osv=1)[source],
         "population des métadonnées")
    if state=="ok" and source=="osv":
        need(len(row["items"])==1,"réponse OSV incomplète")
    for item in row["items"]:
        check_item(item,source)
    errors[source]=0 if state in ("ok","absent") else errors[source]+1
    if row["quota_stop"] or code in limits["stop_status"] or errors[source]>=limits["max_consecutive_failures"]:
        stop.add(source)


def selection_independent(frame,old):
    """Deuxième construction par dictionnaire et minimum de dates, sans examiner NVD ou OSV."""
    best={}
    for page in frame:
        month=page["month"]
        for pos,x in enumerate(page["items"],1):
            ident=x["cve"]
            if (not ident or ident in old or not x["ghsa"] or x["ambiguous"] or not x["reviewed"]
                 or x["withdrawn"] is not None or x["published"] in (None,"invalide")):
                continue
            if c.date_utc(x["published"],"ghsa").isoformat()[:7]!=month:
                continue
            event=(c.parse(x["published"],"ghsa")[0],x["ghsa"],month,pos)
            best[ident]=min(event,best.get(ident,event))
    ordered=[]
    for month in c.MONTHS:
        def score(key):
            return c.sha(f"20261229|{month}|{key}".encode("utf-8")),key
        eligible=sorted([k for k,e in best.items()if e[2]==month],key=score)
        for i,k in enumerate(eligible[:20],1):
            ordered.append((month,i,k,best[k][1],best[k][3]))
    return ordered


def verify_freeze():
    for name,pin in (("gel.sha256","17b115d8ec85aeb94528ae37bedf8ab5bc1abf276609fad24d85a1cac7292c7e"),
                     ("gel-suite.sha256","2d5eb1e811b5375718b3fe7c718e7315ebabbfa8ea6e011e786d10a95dfdcefd")):
        raw=(c.BASE/name).read_bytes()
        need(c.sha(raw)==pin,"empreinte du gel")
        for line in raw.decode().splitlines():
            match,f=line.split("  ",1)
            need(c.sha((c.BASE/f).read_bytes())==match,"instrument gelé différent")


def interruptions(data,requests,complete):
    need(data and data[0]==dict(event="interruption",after=COUNT,utc="2026-12-29T19:13:49+00:00",
                cause="capacite",host_available_MiB=1111,prefix=PREFIX,selection=SELECTION),
         "interruption initiale")
    expected=[r["seq"] for r in requests[COUNT:]if r["state"]!="non_demande"]
    observed=[]
    paused=False
    for i,x in enumerate(data[1:],1):
        typ=x["event"]
        c.parse(x["utc"],"local")
        need(type(x["available_bytes"]) is int and x["available_bytes"]>=0,"capacité")
        need(set(x)=={"event","utc","available_bytes","seq" if typ=="avant_appel" else "after"},"champs du contrôle")
        if typ=="avant_appel":
            need(not paused and x["available_bytes"]>=MIN,"appel pendant pause")
            observed.append(x["seq"])
        elif typ=="suite":
            need(i==1 and x["after"]==39,"origine de la reprise")
        elif typ=="pause":
            need(not paused and x["available_bytes"]<MIN,"pause")
            paused=x["after"]
        elif typ=="retour":
            need(paused and x["after"]==paused and x["available_bytes"]>=MIN,"retour")
            paused=False
        elif typ=="fin":
            need(i==len(data)-1 and not paused and x["after"]==len(requests),"fin")
        else:
            raise ValueError("événement inconnu")
    need(observed==expected,"nombre d’appels après reprise")
    if complete:
        need(data[1]["event"]=="suite" and data[-1]["event"]=="fin","reçu de fin")


def verify_capture(folder,partial=False):
    config=c.protocol()
    verify_freeze()
    previous=c.previous()
    raw=(folder/"observations.jsonl").read_bytes()
    need(raw.endswith(b"\n"),"journal tronqué")
    need(c.sha(b"".join(raw.splitlines(keepends=True)[:COUNT]))==PREFIX,"préfixe avant interruption")
    rows=[load(line) for line in raw.splitlines()]
    need(39<=len(rows)<=528,"budget d’appels")
    counts,errors,stop,prior=Counter(),Counter(),set(),{}
    for index,month in enumerate(c.MONTHS):
        check_request(rows[index],("ghsa",month,[]),index+1,stop,counts,errors,prior,config["http"])
    frame,sample=c.select(rows[:24],previous)
    secondary=selection_independent(rows[:24],previous)
    need(secondary==[(x["month"],x["rank"],x["cve"],x["ghsa"],x["index"])for x in sample],
         "rang de sélection différent")
    expected=(c.encode(sample)+"\n").encode()
    need((folder/"selection.json").read_bytes()==expected and c.sha(expected)==SELECTION
         and len(sample)==480,"cohorte modifiée")
    schedule=list(c.schedule(sample))
    need(len(schedule)+24==528 and (partial or len(rows)==528),"nombre d’appels")
    for index,event in enumerate(schedule[:len(rows)-24],24):
        check_request(rows[index],event,index+1,stop,counts,errors,prior,config["http"])
    if not partial or (folder/"interruptions.jsonl").exists():
        journal=[load(line)for line in (folder/"interruptions.jsonl").read_bytes().splitlines()]
        interruptions(journal,rows,not partial)
    if partial:
        need(len(rows)<528,"cohorte complète classée partielle")
        return rows,frame,sample,None
    manifest=load((folder/"recu.json").read_bytes())
    need(set(manifest)==set("protocol selection records attempts stopped n end_utc scripts".split()),
         "champs du reçu")
    need(manifest["protocol"]==c.PINS["protocole.json"],"version du plan")
    need(manifest["scripts"]=={k:c.sha((c.BASE/k).read_bytes())for k in ("collecter.py","commun.py")},
         "version de l’instrument")
    need(c.sha(raw)==manifest["records"] and manifest["selection"]==SELECTION and manifest["n"]==480,
         "empreinte du journal")
    need(manifest["attempts"]==dict(counts) and manifest["stopped"]==sorted(stop),
         "arrêts ou volumes HTTP")
    need(c.parse(manifest["end_utc"],"local")[0]>=max(prior.values()),"date du reçu")
    return rows,frame,sample,manifest

