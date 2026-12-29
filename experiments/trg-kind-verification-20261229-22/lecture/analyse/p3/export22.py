"""Descriptive P3 export from the v2.2 ledger and authenticated v2.1 prefix. Python standard library only."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics

CURRENT = "dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b"
PREVIOUS = "696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f"
NS = 10**9
HORIZONS = (5,10,30,60)
STREAMS = ("pods","assessments","deployments")
QUALIFICATIONS = (("p3-wave",10,1),("p3-ramp-20",20,2),("p3-ramp-40",40,4),("p3-ramp-80",80,8))
MEASURES = ("spread_s","verified_wave_median_s","first_read_median_s","state_median_s",
    "convergence_observed_s","convergence_ok_s","convergence_censored_observed_s",
    "follow_pods_s","follow_assessments_s","follow_deployments_s","follow_min_three_s",
    "controller_cpu_s","controller_cpu_cores","controller_rss_peak_MiB",
    "manager_cpu_s","manager_rss_high_MiB","metrics_window_s","manager_window_s",
    "queue_mean_s","work_mean_s","queue_minus_work_s","queue_depth_peak","active_workers_peak",
    "queue_retries","api_calls","api_429","reconcile_errors","throttle_s","collector_calls")
META = ("cohort","wave","protocol_version","block","size","workers","attempt_number","first","status")
OBSERVATIONS = ("strict","three_streams_3s","legacy_verdict","window_resets","effective",
    "confirmed_late","gaps_unconfirmed","incomplete","reappearances","replacements",
    "censored_horizon","censored_follow","metrics_samples","queue_total_s","queue_events",
    "work_total_s","work_events","source_errors")
WAVE_COLUMNS = META + OBSERVATIONS + MEASURES + tuple(f"confirmed_{h}s" for h in HORIZONS)


def check(test):
    if not test:
        raise ValueError("P3 evidence inconsistent")


def value(x, *, signed=False, nullable=False):
    if x is None and nullable:
        return None
    check(type(x) in (float,int) and math.isfinite(x) and (signed or x>=0))
    return x


def count(x):
    check(type(x) is int and x>=0)
    return x


def flag(x):
    check(type(x) is bool)
    return x


def scale(x, unit):
    return value(x,nullable=True)/unit if x is not None else None


def ratio(a,b):
    return a/b if b and a is not None else None


def med(values):
    values=[v for v in values if v is not None]
    return statistics.median(values) if values else None


def read(path):
    check(path.resolve()==path and path.is_file())
    return path.read_bytes()


def lines(path):
    data=read(path)
    check(not data or data.endswith(b"\n"))
    return [json.loads(line) for line in data.splitlines()]


CONTROLS={
    "supp-p3-01-20-1":("S01",20,1), "supp-p3-01-80-1":("S02",80,1),
    "supp-p3-02-80-2":("S03",80,2), "supp-p3-03-80-4":("S04",80,4),
}


def control_slots(plan,supplementary):
    """The supplementary observations have independent keys, not retries of main waves."""
    entries=[row for row in supplementary if row.get("exp")=="p3"]
    check(len(entries)==len(CONTROLS) and {row["id"] for row in entries}==set(CONTROLS))
    for t in entries:
        pseudo,n,w=CONTROLS[t["id"]]
        check(t["size"]==n and t["workers"]==w and count(t["block"])>0)
        plan["supplementary",t["id"]]=(t,pseudo)


def protocol(root):
    root=root.resolve(strict=True)
    base=root/"continuation" if (root/"continuation").is_dir() else root
    data=read(base/"protocol.yaml")
    pin=hashlib.sha256(data).hexdigest()
    check(read(base/"inventory/protocol.sha256").decode().strip()==pin)
    check(pin==CURRENT and read(base.parent/"protocol.yaml")==data)
    p=json.loads(data)
    check(p["version"]=="2.2-kind" and p["stage"]=="frozen")
    eligible=[t for t in p["main"] if t["exp"]=="p3"]
    plan={}
    for i,(ident,n,w) in enumerate(QUALIFICATIONS,1):
        t=dict(id=ident,exp="p3",size=n,workers=w,block=1)
        plan["pilot",ident]=(t,f"Q{i:02}")
    slots=set()
    for t in eligible:
        unit=(count(t["block"]),count(t["size"]),count(t["workers"]))
        check(1<=unit[0]<=10 and unit[1] in (10,20,40,80) and unit[2] in (1,2,4,8))
        check(unit not in slots and ("main",t["id"]) not in plan)
        slots.add(unit)
        plan["main",t["id"]]=(t,f"M{count(t['trial']):03}")
    control_slots(plan,p["supplementary"])
    check(len({pseudo for _,pseudo in plan.values()})==len(plan))
    return base,pin,p["campaign"],plan


def authenticated_journal(base,pin,campaign):
    """Authenticate every byte of the sealed prefix. Later entries must use the new protocol."""
    root=base.parent
    frozen=read(root/"protocol.yaml")
    check(hashlib.sha256(frozen).hexdigest()==pin==CURRENT)
    proto=json.loads(frozen)
    check(proto["campaign"]==campaign)
    prior=root.parents[1]/"v2.1"/root.name
    old=read(root/"plans/protocol-2.1.yaml")
    check(hashlib.sha256(old).hexdigest()==proto["support"]["plans/protocol-2.1.yaml"]==
          proto["previous_protocol_sha256"]==proto["amendment"]["previous_sha256"]==PREVIOUS)
    check(read(prior/"protocol.yaml")==read(prior/"continuation/protocol.yaml")==old)
    previous=json.loads(old)
    check(previous["version"]=="2.1-kind" and previous["stage"]=="frozen" and
          previous["amendment"]==proto["conditions_21"] and all(previous[k]==proto[k]
          for k in ("campaign","main","p2","supplementary","code","parent_sha256","seed","total","previous")))
    lineage=read(root/"plans/lineage-2.1.json")
    check(hashlib.sha256(lineage).hexdigest()==proto["support"]["plans/lineage-2.1.json"])
    proof=json.loads(lineage)
    check(proof["protocol"]==PREVIOUS)
    prior_bytes=read(prior/"continuation/logs/attempts.jsonl")
    check(prior_bytes.endswith(b"\n") and hashlib.sha256(prior_bytes).hexdigest()==proof["journal_sha256"])
    data=read(base/"logs/attempts.jsonl")
    check(data.startswith(prior_bytes) and data.endswith(b"\n"))
    log=[]
    accepted={}
    prefix_starts=set()
    for chunk,expected in ((prior_bytes,PREVIOUS),(data[len(prior_bytes):],CURRENT)):
        for line in chunk.splitlines():
            r=json.loads(line)
            check(r["campaign"]==campaign)
            if r["tag"] in ("start","owned","end","replayed"):
                attempt=r["attempt"]
                check((attempt in proof["attempts"])==(expected==PREVIOUS))
                if r["tag"]!="replayed":
                    check(r["protocol"]==expected)
                if expected==PREVIOUS:
                    if r["tag"]=="start":
                        check(attempt not in prefix_starts)
                        prefix_starts.add(attempt)
                    elif r["tag"]=="end":
                        check(attempt in prefix_starts and attempt not in accepted)
                        accepted[attempt]=r["status"]
            log.append(r)
    check(accepted==proof["attempts"] and set(accepted)==prefix_starts)
    return log


def ledger(base,pin,campaign,plan):
    """Only records with a consistent start, terminal end and later replay marker yield outcomes."""
    log=authenticated_journal(base,pin,campaign)
    history=defaultdict(list)
    records={}
    for row in log:
        tag=row["tag"]
        if tag not in ("start","end","replayed"):
            continue
        name=row["trial"]
        key=(row["stage"],name)
        if key not in plan:
            check(not name.startswith(("p3-","supp-p3-")) and row.get("plan",{}).get("exp")!="p3")
            continue
        t,pseudo=plan[key]
        attempt=row["attempt"]
        check(row["lane"]=="kindnet" and row["campaign"]==campaign and
              re.fullmatch(re.escape(key[0]+"-"+name+"-")+r"[a-f0-9]{12}",attempt))
        if tag!="replayed":
            check(row["plan"]==t)
        if tag=="start":
            prior=history[key][-1] if history[key] else None
            check(attempt not in records and row["retry_of"]==(prior["attempt"] if prior else None)
                  and (not prior or prior["end"]=="invalid"))
            entry=dict(attempt=attempt,key=key,number=len(history[key])+1,
                       version="2.1" if row["protocol"]==PREVIOUS else "2.2",
                       namespace=row["namespace"],end=None,replayed=False)
            records[attempt]=entry
            history[key].append(entry)
        elif tag=="end":
            entry=records[attempt]
            check(entry["key"]==key and not entry["end"] and
                  entry["namespace"]==row["namespace"] and row["status"] in ("ok","censored","invalid"))
            entry["end"]=row["status"]
        else:
            entry=records[attempt]
            check(entry["key"]==key and entry["end"] in ("ok","censored") and not entry["replayed"])
            entry["replayed"]=True
    return history


def duration(info):
    n=value(info["n"],nullable=True)
    elapsed=value(info["total_s"],nullable=True)
    average=value(info["mean_s"],nullable=True)
    if n is not None:
        check(float(n).is_integer())
    expected=ratio(elapsed,n)
    check((expected is None and average is None) or
          (expected is not None and average is not None and math.isclose(expected,average,abs_tol=1e-10)))
    return n,elapsed,average


def follow_fields(obs):
    strict=flag(obs["strict"])
    bound=obs["last_lower_ns_by_stream"]
    ids=obs["last_event_by_stream"]
    check(set(bound)==set(ids)==set(STREAMS) and ids["pods"]==obs["final_pods"])
    check(all(type(x) is str and x for x in ids.values()) and len(set(ids.values()))==3)
    check(bound["pods"]==obs["lower_ns"] and (not strict or obs["closing_event"]==obs["final_pods"]))
    if obs["origin_mono_ns"] is None:
        check(all(val is None for val in bound.values()) and not strict)
    else:
        count(obs["origin_mono_ns"])
        check(all(type(val) is int for val in bound.values()) and strict==(bound["pods"]>=3*NS))
    all3=strict and all(v>=3*NS for v in bound.values())
    check(flag(obs["sensitivity_all_start_3s"])==all3)
    offsets={f"follow_{k}_s": v/NS if v is not None else None for k,v in bound.items()}
    offsets["follow_min_three_s"]=min(offsets.values()) if obs["origin_mono_ns"] is not None else None
    return dict(strict=strict,three_streams_3s=all3,legacy_verdict=flag(obs["legacy_verdict"]),
                window_resets=count(obs["resets"]),**offsets)


def metric_fields(m,o):
    span=(count(m["end_ns"])-count(m["start_ns"]))/NS
    manager_span=(count(o["end"]["mono_ns"])-count(o["start"]["mono_ns"]))/NS
    check(span>0 and manager_span>0)
    cpu=value(m["cpu_s"],nullable=True)
    own=value(o["cpu_self_s"])
    check(math.isclose(own,sum(value(o["end"][k])-value(o["start"][k])
                               for k in ("user_s","sys_s")),abs_tol=1e-9))
    qn,qt,qm=duration(m["queue"])
    wn,wt,wm=duration(m["work"])
    return dict(metrics_samples=count(m["samples"]),metrics_window_s=span,manager_window_s=manager_span,
        controller_cpu_s=cpu,controller_cpu_cores=ratio(cpu,span),
        controller_rss_peak_MiB=scale(m["rss_peak_bytes"],2**20),manager_cpu_s=own,
        manager_rss_high_MiB=scale(o["end"]["rss_high_KiB"],1024),
        queue_events=qn,queue_total_s=qt,queue_mean_s=qm,work_events=wn,work_total_s=wt,
        work_mean_s=wm,queue_minus_work_s=qm-wm if qm is not None and wm is not None else None,
        queue_depth_peak=value(m["queue_depth_peak"],nullable=True),
        active_workers_peak=value(m["active_peak"],nullable=True),
        queue_retries=value(m["retries"],nullable=True),api_calls=value(m["api_calls"],nullable=True),
        api_429=value(m["api_429"],nullable=True),reconcile_errors=value(m["errors"],nullable=True),
        throttle_s=value(m["throttle"]["total_s"],nullable=True),
        collector_calls=value(m["collector_calls"],nullable=True))


def wave(base,campaign,plan,entry):
    check(entry["replayed"] and entry["end"] in ("ok","censored"))
    key,attempt=entry["key"],entry["attempt"]
    t,pseudo=plan[key]
    [r]=lines(base/"logs"/(attempt+"-result.jsonl"))
    [cost]=lines(base/"logs"/(attempt+"-overhead.jsonl"))
    n=count(t["size"])
    check(r["complete"] is True and r["experiment"]=="P3" and r["campaign"]==campaign and
          r["attempt_id"]==attempt and r["namespace"]==entry["namespace"] and
          r["target"]=="kind-wsl" and r["variant"]=="kind-wsl-api-grace0" and
          r["pilot"] is (key[0]=="pilot") and r["status"]==entry["end"] and
          all(count(r[k])==t[k] for k in ("size","workers","block")))
    items=r["artifacts"]
    check(len(items)==n and len({x["ref"] for x in items})==n and
          {x["slot"] for x in items}=={f"d{i:03}" for i in range(n)} and
          all(count(r["counts"][k])==n for k in ("digests","assessments","deployments","pods")))
    start=min(count(x["t0_ns"]) for x in items)
    spread=(max(x["t0_ns"] for x in items)-start)/NS
    check(math.isclose(spread,value(r["spread_s"]),abs_tol=1e-9))
    for x in items:
        check(x["trigger_event"] and x["source_event"])
        if x["verified_s"] is not None:
            value(x["verified_s"])
            check(x["outcome"]=="confirmed" and x["scale_zero"] is True and
                  x["final_state"]=="REVOKED" and all(x[k] for k in ("api_event","scale_event","state_event")))
        else:
            check(x["outcome"] in ("incomplete","observation_gap"))
    effective=[x for x in items if x["verified_s"] is not None]
    check(count(r["effective"])==len(effective) and r["all_effective"] is (len(effective)==n))
    conv=value(r["convergence_s"],nullable=True)
    if len(effective)==n:
        check(conv is not None and math.isclose(conv,max((x["t0_ns"]-start)/NS+x["verified_s"]
                                                         for x in items),abs_tol=1e-9))
    else:
        check(conv is None)
    confirmations={}
    for h in HORIZONS:
        by=sum(x["verified_s"]<=h for x in effective)
        stored=r["by_horizon"][str(h)]
        check(count(stored["confirmed"])==by and count(stored["total"])==n)
        confirmations[f"confirmed_{h}s"]=by
    follow=follow_fields(r["follow"])
    by60=confirmations["confirmed_60s"]
    positive=follow["strict"] and by60==n
    check(r["status"]==("ok" if positive else "censored"))
    m=r["metrics"]
    check(m["workers"] is None or value(m["workers"])==t["workers"])
    metrics=metric_fields(m,cost)
    result=dict(cohort=key[0],wave=pseudo,protocol_version=entry["version"],
        block=t["block"],size=n,workers=t["workers"],
        attempt_number=entry["number"],first=entry["number"]==1,status=r["status"],
        spread_s=spread,effective=len(effective),confirmed_late=len(effective)-by60,
        gaps_unconfirmed=sum(x["outcome"]=="observation_gap" for x in items),
        incomplete=sum(x["outcome"]=="incomplete" for x in items),
        reappearances=sum(count(x["reappearances"]) for x in items),
        replacements=sum(len(x["replacements"]) for x in items),
        censored_horizon=by60<n,censored_follow=not follow["strict"],
        source_errors=count(r["instrumentation"]["source_errors"]),
        verified_wave_median_s=med(x["verified_s"] for x in items),
        first_read_median_s=med(value(x["first_read_s"],signed=True,nullable=True) for x in items),
        state_median_s=med(value(x["state_seen_s"],signed=True,nullable=True) for x in items),
        convergence_observed_s=conv,convergence_ok_s=conv if positive else None,
        convergence_censored_observed_s=conv if not positive else None,
        **metrics,**confirmations,**follow)
    check(set(result)==set(WAVE_COLUMNS))
    return result


def additions(rows, column):
    values=[w[column] for w in rows if w[column] is not None]
    return sum(values) if values else None


def reduce_cell(stage,mode,keys,plan,history,eligible):
    treatment=plan[keys[0]][0]
    n=treatment["size"]
    started=[key for key in keys if history.get(key)]
    attempts=[a for key in keys for a in history.get(key,[])]
    selection=[eligible[key] for key in keys if key in eligible and
               (mode=="slots" or eligible[key]["first"])]
    valid=len(selection)
    unknown=len(started)-valid
    check(unknown>=0)
    out=dict(cohort=stage,mode=mode,size=n,workers=treatment["workers"],planned=len(keys),
        started_slots=len(started),not_started=len(keys)-len(started),attempts=len(attempts),
        invalid_attempts=sum(a["end"]=="invalid" for a in attempts),
        first_invalid=sum(history[k][0]["end"]=="invalid" for k in started),
        in_progress=sum(a["end"] is None for a in attempts),
        ended_without_replay=sum(a["end"] in ("ok","censored") and not a["replayed"] for a in attempts),
        analyzed=valid,unmeasured_started_slots=unknown,
        from_21=sum(w["protocol_version"]=="2.1" for w in selection),
        from_22=sum(w["protocol_version"]=="2.2" for w in selection),
        retries_included=sum(not w["first"] for w in selection),
        ok=sum(w["status"]=="ok" for w in selection),
        censored=sum(w["status"]=="censored" for w in selection))
    check(out["ok"]+out["censored"]==valid)
    for k in ("strict","three_streams_3s","legacy_verdict","window_resets","effective",
              "confirmed_late","gaps_unconfirmed","incomplete","censored_horizon","censored_follow",
              "replacements","reappearances","source_errors"):
        out[k]=sum(w[k] for w in selection)
    out["censored_both"]=sum(w["censored_horizon"] and w["censored_follow"] for w in selection)
    out["ok_rate"]=ratio(out["ok"],valid)
    out["wave_ok_min_started"]=ratio(out["ok"],len(started))
    out["wave_ok_max_started"]=ratio(out["ok"]+unknown,len(started))
    out["cohort_digests"]=n*valid
    out["started_digests"]=n*len(started)
    for h in HORIZONS:
        count_h=sum(w[f"confirmed_{h}s"] for w in selection)
        out[f"confirmed_{h}s"]=count_h
        out[f"all_confirmed_waves_{h}s"]=sum(w[f"confirmed_{h}s"]==n for w in selection)
        out[f"rate_{h}s"]=ratio(count_h,n*valid)
        out[f"min_started_{h}s"]=ratio(count_h,n*len(started))
        out[f"max_started_{h}s"]=ratio(count_h+unknown*n+out["gaps_unconfirmed"],n*len(started))
    for k in MEASURES:
        vals=[w[k] for w in selection if w[k] is not None]
        out[k+"_n"]=len(vals)
        out[k+"_median"]=med(vals)
        out[k+"_min"]=min(vals,default=None)
        out[k+"_max"]=max(vals,default=None)
    for k in ("controller_cpu_s","manager_cpu_s","metrics_window_s","manager_window_s"):
        out[k+"_sum"]=additions(selection,k)
    for category in ("queue","work"):
        values=[w for w in selection if w[category+"_events"] and w[category+"_total_s"] is not None]
        total=additions(values,category+"_total_s")
        count_jobs=additions(values,category+"_events")
        out[category+"_events"]=count_jobs
        out[category+"_weighted_mean_s"]=ratio(total,count_jobs)
    return out


def summarize(base,pin,campaign,plan):
    history=ledger(base,pin,campaign,plan)
    eligible={}
    for key,entries in history.items():
        closed=[a for a in entries if a["replayed"]]
        check(len(closed)<=1)
        if closed:
            eligible[key]=wave(base,campaign,plan,closed[0])
    groups=defaultdict(list)
    for key,(t,pseudo) in plan.items():
        groups[(key[0],t["size"],t["workers"])].append(key)
    tables={}
    stats={}
    for stage in ("pilot","main","supplementary"):
        rows=[eligible[k] for k in plan if k[0]==stage and k in eligible]
        tables[stage+"_waves.csv"]=(WAVE_COLUMNS,rows)
        stats[stage]={}
        for mode in ("first","slots"):
            cells=[reduce_cell(stage,mode,keys,plan,history,eligible)
                   for (cohort,size,workers),keys in sorted(groups.items()) if cohort==stage]
            tables[stage+"_"+mode+".csv"]=(list(cells[0]) if cells else META,cells)
            stats[stage][mode]={k:sum(c[k] for c in cells) for k in
                ("planned","started_slots","not_started","attempts","invalid_attempts","in_progress",
                 "ended_without_replay","unmeasured_started_slots","analyzed","from_21","from_22","retries_included","ok",
                 "censored","strict","three_streams_3s","cohort_digests","confirmed_60s")}
    return tables,dict(schema="P3-2.2",prefix_21_verified=True,unit="wave",selection="end + replayed",totals=stats)


METHOD = """# P3 · Lecture des tableaux

Le journal 2.2 doit prolonger octet pour octet le journal 2.1 authentifié. Les empreintes des
deux protocoles et de la preuve de filiation sont contrôlées avant tout calcul. Les résultats
hérités ne sont pris en compte qu'une fois. La colonne protocol_version donne leur origine.
Les colonnes from_21 et from_22 décomposent l'effectif analysé. L'export lit les lignes start et end du
journal et exige un marqueur replayed postérieur pour publier les mesures. Il vérifie la cohérence des
résumés et des bornes. Il ne refait pas le rejeu des journaux bruts.

Les tableaux pilot isolent les qualifications et les paliers. Les tableaux supplementary
isolent les quatre contrôles indépendants S01 à S04, avec leurs propres premières tentatives.
Ils ne modifient ni les effectifs ni les appariements de la série principale. Les tableaux main ne portent que sur les
lignes P3 du plan commun aux protocoles 2.1 et 2.2. Une cellule correspond à la taille de vague et au nombre de workers du
contrôleur. Une vague constitue une répétition. Les identifiants Q et M sont des ordinaux locaux.
Les numéros de bloc des pilotes ne permettent aucun appariement avec les séries principales.

Le tableau waves contient une ligne par résultat rejoué. Les cellules first retiennent la première
tentative de chaque ligne. Les cellules slots autorisent le résultat rejoué après une invalidation,
une seule fois. Une première tentative invalidée reste inconnue dans first. Les tentatives invalides,
non closes et closes sans marqueur de rejeu sont dénombrées séparément. Aucune valeur n'est
imputée à une vague non démarrée. Les deux vues ne doivent pas être additionnées.

Les colonnes confirmed à 5, 10, 30 et 60 secondes comptent les artefacts vérifiés depuis leur propre
publication. Les taux utilisent tous les artefacts des vagues analysées, censures comprises.
Les intervalles min_started et max_started divisent par le nombre d'artefacts des lignes démarrées.
La borne supérieure ajoute les lignes sans mesure exploitable et les artefacts dont l'absence de
confirmation correspond à une lacune d'observation. Ces bornes de sensibilité ne sont pas des
intervalles de confiance. Les bornes wave_ok considèrent les seules lignes sans mesure comme
indéterminées. Les résultats censurés ne comptent pas comme succès.

Le suivi strict compare le début de la dernière liste Pods à l'origine commune de la période de
surveillance continue. Le seuil est de trois secondes. Les trois colonnes follow donnent les bornes
inférieures de durée depuis cette origine, en secondes, pour Pods, évaluations et Deployments.
Une valeur négative reste signée. Une origine absente laisse les bornes vides. three_streams_3s exige
les trois débuts à trois secondes ou plus dans une analyse de sensibilité. legacy_verdict rapporte
l'ancien critère produit par le rejeu. Une vague ok exige le suivi strict Pods et toutes les
confirmations à 60 secondes. Les censures d'horizon et de suivi peuvent se recouvrir.

La convergence observée va de la première publication à la dernière vérification de la vague entière.
Elle reste vide si un seul artefact manque. Une convergence complète peut donc être observée après
l'horizon ou avec un suivi insuffisant. Les tableaux séparent sa description brute, la sous-population
ok et les éventuelles observations de vagues censurées. Aucune censure n'est remplacée par 60 s.
Les médianes de temps ont un effectif explicite, sans correction de censure.

controller_cpu_s est la différence du compteur CPU du contrôleur sur la fenêtre de métriques.
controller_cpu_cores est son rapport à la durée de cette fenêtre. controller_rss_peak_MiB est le
maximum échantillonné. manager_cpu_s concerne le gestionnaire, ses observateurs et la source embarquée
sur leur propre fenêtre. manager_rss_high_MiB est le maximum du processus depuis son démarrage et
peut hériter des vagues antérieures. Les deux fenêtres et les deux processus sont distincts.
La profondeur de file et le nombre actif sont des maxima échantillonnés. queue_mean_s et work_mean_s
décrivent les durées moyennes de file et de travail par vague. Les médianes donnent le même poids à
chaque vague. Les weighted_mean_s pondèrent par le nombre d'événements instrumentés. Les compteurs
absents restent vides. Ces mesures descriptives ne désignent pas à elles seules un goulot causal.
"""


def export(root,destination):
    """Read inputs first. Reserve an entirely new destination and never replace a file."""
    base,pin,campaign,plan=protocol(Path(root))
    dest=Path(destination).absolute()
    check(dest.parent.is_dir() and not dest.exists() and not dest.is_symlink())
    check(not dest.resolve().is_relative_to(base))
    tables,summary=summarize(base,pin,campaign,plan)
    dest.mkdir(mode=0o700,exist_ok=False)
    for name,(headers,rows) in tables.items():
        with (dest/name).open("x",encoding="utf-8",newline="") as f:
            writer=csv.DictWriter(f,fieldnames=headers)
            writer.writeheader()
            writer.writerows(rows)
    with (dest/"method.md").open("x",encoding="utf-8") as f:
        f.write(METHOD)
    with (dest/"summary.json").open("x",encoding="utf-8") as f:
        json.dump(summary,f,ensure_ascii=False,allow_nan=False,indent=2)
        f.write("\n")
    return summary


if __name__=="__main__":
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ROOT",type=Path)
    parser.add_argument("DEST",type=Path)
    args=parser.parse_args()
    try:
        print(json.dumps(export(args.ROOT,args.DEST),allow_nan=False,ensure_ascii=False))
    except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError,RuntimeError) as err:
        raise SystemExit("Export P3 refusé. Vérifier la destination neuve et la cohérence du journal ("+
                         type(err).__name__+").") from None
