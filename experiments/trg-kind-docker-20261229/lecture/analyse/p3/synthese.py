"""Synthèse RQ5 hors ligne. Entrées historiques dérivées et export P3 v2.2."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import csv
from functools import lru_cache
import itertools
import json
import math
import os
from pathlib import Path
import random
import statistics

SIZES=(10,20,40,80)
WORKERS=(1,2,4,8)
CELLS=tuple(itertools.product(SIZES,WORKERS))
HORIZONS=(5,10,30,60)
HISTORY="historique"
NEW="reprise"
BOTH="cumul"
DRAWS=5000
SEED=20261227
PERFORMANCE=("convergence_s","spread_s","first_read_median_s","verified_median_s")
COST=("controller_cpu_s","controller_cores","controller_rss_MiB","metrics_window_s","queue_mean_s",
      "work_mean_s","queue_minus_work_s","queue_depth_peak","active_workers_peak","manager_cpu_s",
      "manager_rss_high_MiB","manager_window_s","queue_retries","reconcile_errors")


def check(ok):
    if not ok:
        raise ValueError("Données RQ5 incompatibles")


def rows(root,name):
    f=root/name
    check(f.resolve()==f and f.is_file())
    with f.open(encoding="utf-8-sig",newline="") as src:
        return list(csv.DictReader(src))


def document(root,name):
    f=root/name
    check(f.resolve()==f and f.is_file())
    return json.loads(f.read_bytes())


def flag(text):
    check(text in ("True","False"))
    return text=="True"


def number(text):
    if text in ("",None):
        return None
    val=float(text)
    check(math.isfinite(val))
    return val


def divide(x,y):
    return x/y if y and x is not None else None


def count(text):
    v=int(text)
    check(v>=0)
    return v


def point(row):
    cell=(count(row["size"]),count(row["workers"]))
    check(cell in CELLS)
    return cell


def index(row):
    block=count(row["block"])
    check(1<=block<=10)
    return (block,*point(row))


def normalize(r,old,cohort="main"):
    block,n,w=index(r)
    first=flag(r["first"])
    version=r["version" if old else "protocol_version"]
    check(version in (("1.0","1.1") if old else ("2.1","2.2")))
    check(r["status"] in ("ok","censored"))
    def get(x,y=None):
        return number(r[x if old or not y else y])
    horizons={f"c{h}":count(r[f"confirmed_{h}"+("" if old else "s")]) for h in HORIZONS}
    check(list(horizons.values())==sorted(horizons.values()) and max(horizons.values())<=n)
    strict=flag(r["follow_pods_3s" if old else "strict"])
    streams=flag(r["follow_all_3s" if old else "three_streams_3s"])
    check(not streams or strict)
    conv=get("convergence_s","convergence_observed_s")
    verified=count(r["verified" if old else "effective"])
    check(horizons["c60"]<=verified<=n and (conv is not None)==(verified==n))
    if old:
        check(strict==(get("pods_mono_start_s")>=3))
        check(streams==all(get(k+"_mono_start_s")>=3 for k in ("pods","assessments","deployments")))
    else:
        check(r["cohort"]==cohort and (count(r["attempt_number"])==1)==first)
        check((r["status"]=="ok")==(strict and horizons["c60"]==n))
        check(strict==(get("follow_pods_s") is not None and get("follow_pods_s")>=3))
    cpu=get("controller_cpu_s")
    span=get("metrics_span_s","metrics_window_s")
    q,work=get("queue_mean_s"),get("work_mean_s")
    for key,avg in (("queue",q),("work",work)):
        events=get(key+"_count",key+"_events")
        duration=get(key+"_total_s")
        if avg is not None:
            check(events and duration is not None and math.isclose(duration/events,avg,abs_tol=1e-8))
    unknown=0 if old else count(r["gaps_unconfirmed"])
    check(unknown<=n-verified)
    return dict(stratum=HISTORY if old else NEW,version=version,block=block,size=n,workers=w,
        first=first,status=r["status"],follow_pods_3s=strict,follow_all_3s=streams,verified=verified,
        observation_gaps_unconfirmed=unknown,**horizons,convergence_s=conv,spread_s=get("spread_s"),
        first_read_median_s=get("first_read_median_s"),verified_median_s=get("verified_median_s","verified_wave_median_s"),
        controller_cpu_s=cpu,controller_cores=divide(cpu,span),metrics_window_s=span,
        controller_rss_MiB=divide(get("controller_rss_peak_bytes"),2**20) if old else get("controller_rss_peak_MiB"),
        queue_mean_s=q,work_mean_s=work,queue_minus_work_s=q-work if q is not None and work is not None else None,
        queue_depth_peak=get("queue_depth_peak"),active_workers_peak=None if old else get("active_workers_peak"),
        queue_retries=get("workqueue_requeues","queue_retries"),reconcile_errors=get("reconcile_errors"),
        manager_cpu_s=None if old else get("manager_cpu_s"),
        manager_rss_high_MiB=None if old else get("manager_rss_high_MiB"),
        manager_window_s=None if old else get("manager_window_s"),
        replacement_uids=count(r["replacement_uids" if old else "replacements"]),
        reappearances=count(r["reappearances"]))


def history(root):
    attempts=rows(root,"p3-attempts.csv")
    subjects=defaultdict(list)
    for x in rows(root,"p3-subjects.csv"):
        subjects[x["attempt"]].append(x)
    check(len(subjects)==len(attempts)==len({r["attempt"] for r in attempts}))
    launched=set()
    stats=defaultdict(Counter)
    valid=[]
    for r in attempts:
        key=index(r)
        a=stats[key[1:]]
        a["attempts"]+=1
        check(r["status"] in ("ok","invalid","censored"))
        first=flag(r["first"])
        if first:
            check(key not in launched and not r["retry_of"])
            launched.add(key)
            a["started"]+=1
        else:
            check(key in launched and r["retry_of"])
        if r["status"]=="invalid":
            a["invalid"]+=1
            a["first_invalid"]+=int(first)
            continue
        row=normalize(r,True)
        per=subjects[r["attempt"]]
        check(len(per)==row["size"]==len(set(x["slot"] for x in per)))
        check(all(index(x)==key and flag(x["primary_eligible"])==first and x["status"]==r["status"]
                  and x["version"]==row["version"] for x in per))
        origin=min(count(x["t0_ns"]) for x in per)
        observed=[x for x in per if x["verified_s"]]
        check(len(observed)==row["verified"])
        for h in HORIZONS:
            check(sum(number(x["verified_s"])<=h for x in observed)==row[f"c{h}"])
        if row["convergence_s"] is not None:
            conv=max((count(x["t0_ns"])-origin)/1e9+number(x["verified_s"]) for x in observed)
            check(math.isclose(conv,row["convergence_s"],abs_tol=1e-8))
        check(math.isclose((max(count(x["t0_ns"]) for x in per)-origin)/1e9,row["spread_s"],abs_tol=1e-8))
        valid.append(row)
    check(len({index(w) for w in valid})==len(valid))
    review=document(root,"p3-review.json")
    first=[w for w in valid if w["first"]]
    check(review["scope"]=="baseline/main" and review["attempts"]==len(attempts) and
          review["first"]==len(launched) and review["valid_first"]==len(first) and
          review["subjects"]==sum(w["size"] for w in first) and
          review["subjects_unknown"]==sum(n*a["first_invalid"] for (n,_),a in stats.items()))
    return valid,stats,launched


def current(root,historical):
    summary=document(root,"summary.json")
    check(summary["schema"]=="P3-2.2" and summary["prefix_21_verified"] is True and
          summary["unit"]=="wave" and summary["selection"]=="end + replayed")
    valid=[normalize(r,False) for r in rows(root,"main_waves.csv")]
    check(len({index(w) for w in valid})==len(valid))
    check(not historical.intersection(index(w) for w in valid))
    old=Counter(k[1:] for k in historical)
    stats={}
    for view in ("first","slots"):
        bycell=rows(root,f"main_{view}.csv")
        check(len(bycell)==len(CELLS) and set(map(point,bycell))==set(CELLS))
        for r in bycell:
            key=point(r)
            selected=[w for w in valid if point(w)==key and (view=="slots" or w["first"])]
            check(r["cohort"]=="main" and r["mode"]==view and count(r["planned"])+old[key]==10)
            check(len(selected)==count(r["analyzed"]) and count(r["started_slots"])<=count(r["planned"]))
            check(sum(w["status"]=="censored" for w in selected)==count(r["censored"]))
            for h in HORIZONS:
                check(sum(w[f"c{h}"] for w in selected)==count(r[f"confirmed_{h}s"]))
            info=Counter(started=count(r["started_slots"]),invalid=count(r["invalid_attempts"]),
                first_invalid=count(r["first_invalid"]),attempts=count(r["attempts"]),
                in_progress=count(r["in_progress"]),no_replay=count(r["ended_without_replay"]))
            check(info["attempts"]>=info["started"]>=len(selected))
            if view=="first":
                stats[key]=info
            else:
                check(stats[key]==info)
        totals=summary["totals"]["main"][view]
        for k in ("analyzed","planned","started_slots","not_started","attempts","invalid_attempts",
                  "in_progress","ended_without_replay","censored","cohort_digests","confirmed_60s"):
            check(sum(count(r[k]) for r in bycell)==totals[k])
    return valid,stats


@lru_cache(maxsize=32)
def samples(n):
    """Fixed wave bootstrap indices. Quantiles of means and medians use the same draws."""
    rng=random.Random(SEED+n)
    return [tuple(sorted(rng.choices(range(n),k=n))) for _ in range(DRAWS)]


def interval(xs,mean=False):
    """Percentile intervals. Two or more independent waves or matched blocks required."""
    xs=sorted(x for x in xs if x is not None)
    n=len(xs)
    if n<2:
        return None,None
    if xs[0]==xs[-1]:
        return xs[0],xs[0]
    if mean:
        draws=[sum(xs[i] for i in s)/n for s in samples(n)]
    else:
        a,b=(n-1)//2,n//2
        draws=[(xs[s[a]]+xs[s[b]])/2 for s in samples(n)]
    draws.sort()
    return draws[math.floor(.025*(DRAWS-1))],draws[math.ceil(.975*(DRAWS-1))]


def median(seq):
    vals=[x for x in seq if x is not None]
    return statistics.median(vals) if vals else None


def measure(seq):
    xs=[x for x in seq if x is not None]
    low,high=interval(xs)
    return dict(n=len(xs),median=median(xs),ci95_low=low,ci95_high=high)


def sign_test(xs):
    n=sum(v!=0 for v in xs)
    low=min(sum(v>0 for v in xs),sum(v<0 for v in xs))
    return min(1.,2*sum(math.comb(n,k) for k in range(low+1))/(2**n)) if n else 1.


def holm(rows):
    ordered=sorted(rows,key=lambda x:x["p_sign"] if x["p_sign"] is not None else 1.)
    prev=0
    for i,r in enumerate(ordered):
        if r["p_sign"] is not None:
            prev=max(prev,min(1.,r["p_sign"]*(len(ordered)-i)))
            r["p_holm"]=prev


def selected(rows,stratum,mode="first"):
    return [w for w in rows if (stratum==BOTH or w["stratum"]==stratum or w["version"]==stratum)
            and (mode=="slots" or w["first"]) and (mode!="strict" or w["follow_all_3s"])]


def horizons(waves,n,started,*,strict=False):
    for h in HORIZONS:
        observed=n*len(waves)
        k=sum(w[f"c{h}"] for w in waves)
        gaps=sum(w["observation_gaps_unconfirmed"] for w in waves)
        unknown=n*(started-len(waves))+gaps if started is not None else None
        check(unknown is None or unknown>=0 and k+unknown<=started*n)
        denom=started*n if started is not None else None
        low,high=interval([w[f"c{h}"]/n for w in waves],mean=True)
        yield dict(horizon_s=h,confirmed=k,observed=observed,rate=divide(k,observed),
                   ci95_low=low,ci95_high=high,waves_all_on_time=sum(w[f"c{h}"]==n for w in waves),
                   started_digests=denom,unknown=unknown,started_low=divide(k,denom),
                   started_high=divide(k+unknown,denom) if unknown is not None else None)


def tabulate(waves,stats):
    tables={k:[] for k in ("cells","horizons","costs","versions","comparisons")}
    strata=[HISTORY,NEW,BOTH]
    for layer in strata:
        for mode in ("first","slots","strict"):
            if layer==BOTH and mode=="strict":
                continue
            current=selected(waves,layer,mode)
            for cell in CELLS:
                n,w=cell
                group=[item for item in current if point(item)==cell]
                ctx=dict(stratum=layer,selection=mode,size=n,workers=w)
                a=stats[layer][cell]
                started=a["started"]
                check(len(group)<=started)
                info=dict(ctx,planned=stats[layer][cell]["planned"],started=started,
                    attempts=a["attempts"],invalid_attempts=a["invalid"],first_invalid=a["first_invalid"],
                    in_progress=a["in_progress"],ended_without_replay=a["no_replay"],
                    unstarted=a["planned"]-started,analysed=len(group),
                    retries_selected=sum(not x["first"] for x in group),
                    unavailable=started-len(group),subjects=sum(x["size"] for x in group),
                    native_censored=sum(x["status"]=="censored" for x in group) if layer!=BOTH else None,
                    strict_pods=sum(x["follow_pods_3s"] for x in group) if layer!=BOTH else None,
                    strict_three=sum(x["follow_all_3s"] for x in group) if layer!=BOTH else None,
                    replacements=sum(x["replacement_uids"] for x in group),
                    reappearances=sum(x["reappearances"] for x in group))
                for metric in PERFORMANCE:
                    for col,val in measure(x[metric] for x in group).items():
                        info[metric+"_"+col]=val
                tables["cells"].append(info)
                for row in horizons(group,n,started):
                    tables["horizons"].append(dict(ctx,waves=len(group),**row))
                if layer!=BOTH and mode=="first":
                    for metric in COST:
                        tables["costs"].append(dict(ctx,metric=metric,**measure(x[metric] for x in group)))
    for version in sorted({x["version"] for x in waves}):
        stratum=HISTORY if version.startswith("1.") else NEW
        for n,w in CELLS:
            group=[x for x in selected(waves,version) if point(x)==(n,w)]
            if not group:
                continue
            info=dict(stratum=stratum,version=version,size=n,workers=w,waves=len(group),
                      subjects=n*len(group),strict_pods=sum(x["follow_pods_3s"] for x in group),
                      strict_three=sum(x["follow_all_3s"] for x in group))
            for metric in PERFORMANCE+COST:
                info[metric]=median(x[metric] for x in group)
            for rate in horizons(group,n,None):
                info[f"confirmed_{rate['horizon_s']}s"]=rate["confirmed"]
            tables["versions"].append(info)
    tables["comparisons"]=comparisons(waves)
    return tables


def comparisons(waves):
    """No cross-version pair, even within a block. Unit of resampling = difference within a block."""
    output=[]
    for layer in (HISTORY,NEW,BOTH):
        group={index(w):w for w in selected(waves,layer)}
        for n in SIZES:
            pairs=[]
            split=[]
            for b in range(1,11):
                left,right=group.get((b,n,1)),group.get((b,n,8))
                if not left or not right:
                    continue
                if left["version"]!=right["version"]:
                    split.append(b)
                    continue
                pairs.append((b,left,right))
            outcomes=["convergence_s","rate_10s"]
            if layer!=BOTH:
                outcomes+=["queue_mean_s","work_mean_s","controller_cpu_s","controller_rss_MiB"]
            for metric in outcomes:
                def extract(w):
                    return w["c10"]/n if metric=="rate_10s" else w[metric]
                observed=[(b,extract(right)-extract(left)) for b,left,right in pairs
                          if extract(left) is not None and extract(right) is not None]
                diffs=[v for _,v in observed]
                summary=measure(diffs)
                output.append(dict(stratum=layer,size=n,from_workers=1,to_workers=8,
                    metric=metric,blocks=" ".join(str(b) for b,_ in observed),
                    excluded_cross_version_blocks=" ".join(map(str,split)),
                    **summary,negative=sum(v<0 for v in diffs),positive=sum(v>0 for v in diffs),
                    ties=sum(v==0 for v in diffs),p_sign=sign_test(diffs)
                    if layer==BOTH and len(diffs)>=2 else None,p_holm=None))
    holm([r for r in output if r["stratum"]==BOTH])
    return output


def fmt(x,digits=2):
    if x is None:
        return "—"
    return f"{x:.{digits}f}".replace(".",",")


def percent(x):
    return fmt(x*100,1)+" %" if x is not None else "—"


def interval_text(row,metric="median",scale=1):
    if row[metric] is None:
        return "—"
    label=fmt(row[metric]*scale)
    if row["ci95_low"] is not None:
        label+=f" [{fmt(row['ci95_low']*scale)} à {fmt(row['ci95_high']*scale)}]"
    return label


def descriptive(waves,key):
    return fmt(median(w[key] for w in waves))


def rates(waves,h):
    return divide(sum(w[f"c{h}"] for w in waves),sum(w["size"] for w in waves))


SUPPLEMENTARY={"S01":(1,20,1), "S02":(1,80,1), "S03":(2,80,2), "S04":(3,80,4)}


def controls(hist,new):
    """Report each of the four independent follow-up waves outside the main plan."""
    new=new.resolve(strict=True)
    old=rows(hist.resolve(strict=True),"p3-attempts.csv")
    extra=document(new,"summary.json")["totals"].get("supplementary")
    paths=("supplementary_waves.csv","supplementary_first.csv","supplementary_slots.csv")
    check(all((new/p).is_file()==(extra is not None) for p in paths))
    byid={}
    bycell={}
    if extra is not None:
        for x in rows(new,paths[0]):
            wave=x["wave"]
            check(wave in SUPPLEMENTARY and wave not in byid and index(x)==SUPPLEMENTARY[wave]
                  and x["cohort"]=="supplementary" and x["protocol_version"]=="2.2")
            byid[wave]=normalize(x,False,"supplementary")
        for idx,mode in ((1,"first"),(2,"slots")):
            cells=rows(new,paths[idx])
            check(len(cells)==4 and {point(x) for x in cells}=={v[1:] for v in SUPPLEMENTARY.values()})
            valid=[v for v in byid.values() if mode=="slots" or v["first"]]
            for x in cells:
                found=[v for v in valid if point(v)==point(x)]
                check(x["cohort"]=="supplementary" and x["mode"]==mode and count(x["planned"])==1
                    and count(x["started_slots"])<=1 and count(x["analyzed"])==len(found)
                    and all(sum(v[f"c{h}"] for v in found)==count(x[f"confirmed_{h}s"]) for h in HORIZONS))
                if mode=="slots":
                    bycell[point(x)]=x
            for key in ("planned","analyzed","started_slots","not_started","attempts",
                        "invalid_attempts","ok","censored","cohort_digests","confirmed_60s"):
                check(sum(count(c[key]) for c in cells)==extra[mode][key])
    out=[]
    for pseudo,key in SUPPLEMENTARY.items():
        [earlier]=[r for r in old if index(r)==key and r["first"]=="True"]
        check(number(earlier["pods_utc_end_s"])<3 and earlier["status"]=="ok")
        x=byid.get(pseudo)
        cell=bycell.get(key[1:])
        tag=("not_in_export" if not cell else "not_started" if not count(cell["started_slots"]) else
             x["status"] if x else "no_replayed_result")
        info=dict(control=pseudo,block=key[0],size=key[1],workers=key[2],
            historical_pods_utc_end_s=number(earlier["pods_utc_end_s"]),
            historical_pods_mono_start_s=number(earlier["pods_mono_start_s"]),
            historical_convergence_s=number(earlier["convergence_s"]),
            control_status=tag,
            control_first=x["first"] if x else None,
            control_convergence_s=x["convergence_s"] if x else None,
            control_strict_pods=x["follow_pods_3s"] if x else None,
            control_three_streams=x["follow_all_3s"] if x else None,
            control_invalid_attempts=count(cell["invalid_attempts"]) if cell else None)
        for h in HORIZONS:
            info[f"historical_confirmed_{h}s"]=count(earlier[f"confirmed_{h}"])
            info[f"control_confirmed_{h}s"]=x[f"c{h}"] if x else None
        out.append(info)
    return out


def control_note(rows):
    observed=[r for r in rows if r["control_status"] in ("ok","censored")]
    n=len(observed)
    if n==0:
        outcome="Cet export ne fournit aucun résultat rejoué pour ces contrôles."
    else:
        n_first=sum(v["control_first"] for v in observed)
        n_strict=sum(v["control_three_streams"] for v in observed)
        n_ok=sum(v["control_status"]=="ok" for v in observed)
        outcome=(f"Résultats rejoués pour {n}/4 contrôles, dont {n_first} en première tentative. "
                 f"Succès pour {n_ok}/{n} et suivi des trois flux pendant au moins 3 s pour {n_strict}/{n}.")
    return ("Le plan distingue quatre contrôles indépendants des pilotes de qualification et des reprises "
            "techniques. Ils ciblent les quatre vagues historiques dont le dernier relevé Pods se terminait "
            "avant 3 s selon l'horloge UTC. "+outcome+
            " Ils restent hors des taux et des appariements principaux.")


def significance(rows):
    significant=[r for r in rows if r["p_holm"] is not None and r["p_holm"]<.05]
    if not significant:
        return "Aucun contraste ne franchit le seuil corrigé de 5 %."
    labels={"convergence_s":"convergence","rate_10s":"proportion à 10 s"}
    details=[f"{labels[r['metric']]} à {r['size']} artefacts (p ajusté = {fmt(r['p_holm'],5)})"
             for r in significant]
    if len(details)==1:
        return "Seule la "+details[0]+" franchit le seuil corrigé de 5 %."
    return f"{len(details)} contrastes franchissent le seuil corrigé de 5 %. Les résultats concernent la "+" et la ".join(details)+"."


def report(waves,stats,tables):
    combined=selected(waves,BOTH)
    old=selected(waves,HISTORY)
    new=selected(waves,NEW)
    slots=selected(waves,BOTH,"slots")
    a=sum(stats[BOTH].values(),Counter())
    analysed=len(combined)
    exposed=sum(n*s["started"] for (n,_),s in stats[BOTH].items())
    known=sum(w["size"] for w in combined)
    count10=sum(w["c10"] for w in combined)
    sizes={n:[x for x in combined if x["size"]==n] for n in SIZES}
    paired=[r for r in tables["comparisons"] if r["stratum"]==BOTH]
    fast=next(r for r in paired if r["metric"]=="convergence_s" and r["size"]==80)
    retried=len(selected(waves,HISTORY,"slots"))-len(old)
    failed=sum(x["invalid"] for x in stats[HISTORY].values())
    lines=["# RQ5 · Taille des vagues et concurrence du contrôleur",""]
    if fast["n"]:
        delta=fast["median"]
        change=("plus courte" if delta<0 else "plus longue") if delta else "identique"
        diff=(f" de {fmt(abs(delta))} s" if delta else "")
        lines.append(f"**À 80 artefacts, la convergence avec 8 workers est {change}{diff} "
                     f"en médiane par rapport à 1 worker sur {fast['n']} paires comparables.** "
                     f"À 10 s, la proportion confirmée passe de {percent(rates(sizes[10],10))} pour des vagues de 10 "
                     f"à {percent(rates(sizes[80],10))} pour celles de 80, toutes concurrences confondues.")
    pending=a['in_progress']+a['no_replay']
    outstanding=f" Clôture ou rejeu en attente pour {pending} ligne(s)." if pending else ""
    censored=sum(x["status"]=="censored" for x in new)
    censor_note=(f" Elle compte {censored} vague censurée." if censored==1 else
        f" Elle compte {censored} vagues censurées." if censored else
        " Aucune vague de reprise analysée n'est censurée." if new else "")
    lines.extend(["",f"Sur les 160 vagues prévues, {a['started']} ont démarré. L'analyse principale retient "
        f"{analysed} premières tentatives exploitables, dont {len(old)} historiques et {len(new)} de reprise. "
        f"Elle couvre {known} des {exposed} artefacts lancés. "
        f"{a['first_invalid']} premières tentatives sont invalides.{outstanding} "
        f"Les {160-a['started']} vagues non démarrées et les pilotes restent hors des taux.",
        "",control_note(tables["controles"]),
        "", "## Confirmations par délai", "",
        "| Artefacts par vague | Vagues | Artefacts suivis | 5 s | 10 s | 30 s | 60 s |",
        "|---:|---:|---:|---:|---:|---:|---:|"])
    for n,g in sizes.items():
        lines.append(f"| {n} | {len(g)} | {len(g)*n} | "+" | ".join(percent(rates(g,h)) for h in HORIZONS)+" |")
    uncertain=exposed-known+sum(w["observation_gaps_unconfirmed"] for w in combined)
    lines.extend(["",f"À 10 s, {count10}/{known} artefacts sont confirmés ({percent(rates(combined,10))}). "
        f"Si les {uncertain} résultats indéterminés sont tous défavorables ou tous favorables, "
        f"la proportion parmi les artefacts lancés se situe entre {percent(divide(count10,exposed))} et "
        f"{percent(divide(count10+uncertain,exposed))}. "
        f"La sensibilité qui accepte une reprise valide par ligne donne {percent(rates(slots,10))} "
        f"sur {len(slots)} vagues. L’historique récupère ainsi {retried} lignes après {failed} tentatives invalides. Chaque délai part de la publication propre à l'artefact. "
        "Une confirmation acquise dans les 60 s ne démontre pas une absence continue pendant 60 s.",
        "", "## Comparaisons au sein des blocs", "",
        "Les colonnes de durée donnent la médiane observée, en secondes. Les différences appariées "
        "soustraient le résultat à 1 worker du résultat à 8 workers. Les crochets donnent les IC à 95 %.",
        "", "| Taille | 1 worker | 2 workers | 4 workers | 8 workers | Paires | Écart en s | Écart à 10 s en points |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for n in SIZES:
        meds=[descriptive([r for r in sizes[n] if r["workers"]==w],"convergence_s") for w in WORKERS]
        pair={r["metric"]:r for r in paired if r["size"]==n}
        conv,rate=pair["convergence_s"],pair["rate_10s"]
        howmany=str(conv["n"]) if conv["n"]==rate["n"] else f'{conv["n"]} / {rate["n"]}'
        lines.append(f"| {n} | "+" | ".join(meds)+f" | {howmany} | {interval_text(conv)} | {interval_text(rate,scale=100)} |")
    tests_note=significance(paired)
    lines.extend(["", "La convergence de vague va de la première publication à la dernière vérification de tous les "
        "artefacts. Les comparaisons exigent une première tentative exploitable de chaque côté, de même taille, "
        "même bloc et même version. Les paires incomplètes ou entre versions sont exclues. "
        "Le test bilatéral des signes écarte les égalités, avec correction de Holm pour huit contrastes exploratoires. "
        f"{tests_note} Cette correction ne couvre pas les lectures successives des données. "
        "Ces petits effectifs limitent la précision, même lorsque toutes les différences ont le même sens.",
        "", "## Coûts et suivi par série", "",
        "| Série | Vagues | Trois flux ≥ 3 s | CPU contrôleur en s | RSS maximale en Mio | File en s | Travail en s |",
        "|---|---:|---:|---:|---:|---:|---:|"])
    for v in sorted({w["version"] for w in combined}):
        group=selected(waves,v)
        fields=("controller_cpu_s","controller_rss_MiB","queue_mean_s","work_mean_s")
        lines.append(f"| {v} | {len(group)} | {sum(r['follow_all_3s'] for r in group)} | "+
                     " | ".join(descriptive(group,key) for key in fields)+" |")
    lines.extend(["","À 80 artefacts, les moyennes de file et de travail évoluent différemment selon la concurrence.",
        "", "| Série | Vagues à 1 et 8 workers | File en s, 1 → 8 | Travail en s, 1 → 8 | CPU en s, 1 → 8 |",
        "|---|---:|---:|---:|---:|"])
    for label,seq in (("Historique",old),("Reprise",new)):
        left,right=([x for x in seq if x["size"]==80 and x["workers"]==w] for w in (1,8))
        measures=("queue_mean_s","work_mean_s","controller_cpu_s")
        changes=[descriptive(left,k)+" → "+descriptive(right,k) for k in measures]
        lines.append(f"| {label} | {len(left)} et {len(right)} | "+" | ".join(changes)+" |")
    lines.extend(["","Les coûts sont des médianes de vague. La RSS est le maximum échantillonné du contrôleur. "
        "Les durées de file et de travail sont les moyennes par événement dans chaque vague. La composition des "
        "vagues et les fenêtres de mesure diffèrent selon la série. Ces valeurs ne permettent pas d'attribuer "
        "un goulot à un composant.",
        "",f"La relecture historique constate trois secondes de suivi sur les trois flux dans "
        f"{sum(x['follow_all_3s'] for x in old)}/{len(old)} vagues. La reprise atteint ce seuil dans "
        f"{sum(x['follow_all_3s'] for x in new)}/{len(new)} vagues. Sa règle de succès exige trois secondes "
        f"sur le flux Pods et toutes les confirmations à 60 s.{censor_note} "
        "Les critères de clôture et l'origine du suivi diffèrent. On conserve les verdicts de chaque série "
        "et une sensibilité distincte sur trois flux. Sur ce sous-ensemble, les proportions à 10 s sont "
        f"{percent(rates(selected(waves,HISTORY,'strict'),10))} dans l'historique et "
        f"{percent(rates(selected(waves,NEW,'strict'),10))} dans la reprise. "
        "La synthèse des délais décrit les confirmations observées "
        "à la clôture propre à chaque vague. Elle ne constitue pas un taux de réussite protocolaire commun.",
        "", "Les IC percentiles utilisent 5 000 rééchantillonnages de vagues dans chaque cellule et de "
        "différences de blocs pour les contrastes. Les artefacts d'une vague restent groupés. "
        "Les intervalles manquent sous deux observations et peuvent être dégénérés avec des valeurs identiques. "
        "Une convergence manquante reste absente de la médiane. Les durées complètes mesurées malgré une "
        "censure de suivi restent descriptives.",""])
    return "\n".join(lines)


def synthesize(hist,new):
    historic,hs,started=history(hist.resolve(strict=True))
    current_rows,ns=current(new.resolve(strict=True),started)
    for cell in CELLS:
        hs[cell]["planned"]=hs[cell]["started"]
        ns[cell]["planned"]=10-hs[cell]["planned"]
    stats={HISTORY:hs,NEW:ns,BOTH:{cell:hs[cell]+ns[cell] for cell in CELLS}}
    waves=historic+current_rows
    check(len({index(w) for w in waves})==len(waves))
    tables=tabulate(waves,stats)
    tables["waves"]=waves
    tables["controles"]=controls(hist,new)
    return tables,report(waves,stats,tables)


def save(hist,new,dest):
    dest=dest.absolute()
    check(not dest.exists() and not dest.is_symlink() and dest.parent.is_dir())
    check(not any(dest.resolve().is_relative_to(d.resolve()) for d in (hist,new)))
    tables,md=synthesize(hist,new)
    dest.mkdir(mode=0o700,exist_ok=False)
    for key,table in tables.items():
        with (dest/("rq5-"+key+".csv")).open("x",encoding="utf-8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=list(table[0]))
            writer.writeheader()
            writer.writerows(table)
    with (dest/"RQ5.md").open("x",encoding="utf-8") as f:
        f.write(md)


if __name__=="__main__":
    os.umask(0o077)
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ("HIST","NEW","DEST"):
        ap.add_argument(key,type=Path)
    args=ap.parse_args()
    try:
        save(args.HIST,args.NEW,args.DEST)
    except (OSError,ValueError,TypeError,KeyError,IndexError,ArithmeticError,RuntimeError) as error:
        raise SystemExit("Vérifier les sources, les dénominateurs et le dossier de sortie neuf. "+
                         type(error).__name__) from None
