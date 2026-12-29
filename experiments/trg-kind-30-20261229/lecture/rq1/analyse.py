"""Recalcul des écarts de métadonnées. Entrées historiques et cohorte indépendante."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import random
import statistics as stat
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import commun as c
from controle import verify_capture
from commun import NS, require

HIST="historique"
NEW="independante"
SOURCES=("osv","nvd","ghsa")
TRI="trois_sources"
PAIR="paires"


def field(status,published=None,modified=None):
    if status=="ok" and published in (None,"","invalide"):
        status="date_invalide" if published=="invalide" else "date_absente"
    return dict(status=status,published=published or "",modified=modified or "")


def old_records():
    rows=c.read_csv(c.BASE/"historique/timestamps.csv")
    require(len(rows)==len(c.previous()),"effectif initial")
    output=[]
    for row in rows:
        rec=dict(id=row["cve"],cohort=HIST,month=None)
        for key in SOURCES:
            state=row[key+"_state"]
            require((state=="ok")==bool(row[key]),"date et état historiques")
            if row[key]:
                c.parse(row[key],key)
            rec[key]=field(state,row[key])
        output.append(rec)
    return output


def match(source,row,ident):
    if row["state"]!="ok":
        return field(row["state"])
    items=row["items"]
    exact=[x for x in items if x["cve"]==ident]
    if not exact:
        return field("absent" if source=="nvd" and not any(
            x["cve"] not in row["ids"] for x in items) else "cle_incompatible")
    if len(exact)!=1:
        return field("ambigu")
    [obj]=exact
    state="ok"
    if obj["withdrawn"] is not None or obj.get("rejected"):
        state="retire"
    return field(state,obj["published"],obj["modified"])


def new_records(log,sample):
    by_key={(row["source"],ident):row for row in log for ident in row["ids"]}
    output=[]
    for obj in sample:
        ident=obj["cve"]
        rec=dict(id=ident,cohort=NEW,month=obj["month"],ghsa_id=obj["ghsa"],
                 ghsa=field("ok",obj["published"],obj["modified"]))
        for key in ("nvd","osv"):
            rec[key]=match(key,by_key[key,ident],ident) if (key,ident)in by_key else field("non_demande")
        output.append(rec)
    require(not set(x["id"]for x in output)&c.previous(),"chevauchement historique")
    return output


def period(value):
    month=value.strftime("%Y-%m")
    return "avant" if month<"2022-05" else "apres" if month>"2022-05" else "mai_2022"


def utc(t):
    return datetime.fromtimestamp(t//NS,c.UTC)


def delay(a,b):
    ns_a,unit_a=a
    ns_b,unit_b=b
    return ns_a-ns_b,unit_a+unit_b


def cluster_ci(group):
    clusters=defaultdict(list)
    for row in group:
        clusters[row["month"]].append(row["ns"])
    if len(clusters)<8:
        return None,None
    months=sorted(clusters)
    rng=random.Random(20261229)
    draws=sorted(stat.median([v for m in rng.choices(months,k=len(months))
                              for v in clusters[m]])for _ in range(5000))
    return draws[124],draws[4874]


def old_ci(group):
    rng=random.Random(20261227)
    values=[row["ns"] for row in group]
    draws=sorted(stat.median(rng.choices(values,k=len(values)))for _ in range(5000))
    return draws[124],draws[4874]


def uncertainty(cohort,metric,subset,group):
    if not group or metric.endswith("_modification"):
        return None,None
    if cohort==NEW:
        return cluster_ci(group)
    if metric!="ghsa_nvd" and subset in (PAIR,"mai_2022","hors_mai_2022"):
        return old_ci(group)
    return None,None


def summary(cohort,metric,subset,group,axis="ensemble",level="tous"):
    vals=[r["ns"]for r in group]
    lower,upper=(uncertainty(cohort,metric,subset,group)
                 if axis=="ensemble" else (None,None))
    desc=dict(cohorte=cohort,ecart=metric,population=subset,axe=axis,niveau=level,
              n=len(vals),mois_ghsa=len({r["month"]for r in group}) if cohort==NEW else None,
              negatifs=sum(x<0 for x in vals),nuls=sum(x==0 for x in vals),positifs=sum(x>0 for x in vals),
              negatifs_hors_marge=sum(r["ns"] < -r["margin"]for r in group),
              positifs_hors_marge=sum(r["ns"] > r["margin"]for r in group),
              ordre_sensible=sum(abs(r["ns"])<=r["margin"]for r in group))
    q1,med,q3=stat.quantiles(vals,n=4,method="inclusive")if len(vals)>1 else (
        (vals[0],)*3 if vals else (None,None,None))
    for k,v in (("min",min(vals,default=None)),("q1",q1),("mediane",med),("q3",q3),
                ("max",max(vals,default=None)),("ic95_inf",lower),("ic95_sup",upper)):
        desc[k+"_s"]=v/NS if v is not None else None
        desc[k+"_h"]=v/(NS*3600) if v is not None else None
    return desc


def dimensions(times,ident=None):
    keys={}
    if ident:
        keys["annee_cve"]=ident[4:8]
    for key,ts in times.items():
        d=utc(ts)
        keys["annee_"+key]=str(d.year)
        keys["periode_"+key]=period(d)
        keys["heure_"+key]=d.strftime("%H")
    return keys


def summarize(cohort,metric,subset,group):
    yield summary(cohort,metric,subset,group)
    groups=defaultdict(list)
    for row in group:
        for axis,level in row["dimensions"].items():
            groups[axis,level].append(row)
    for axis in {k for k,_ in groups}:
        if axis.startswith("heure_"):
            for h in range(24):
                groups[axis,f"{h:02d}"]
        if axis.startswith("periode_"):
            for p in ("avant","mai_2022","apres"):
                groups[axis,p]
    for (axis,level),rows in sorted(groups.items()):
        yield summary(cohort,metric,subset,rows,axis,level)


def rekor():
    rows=c.read_csv(c.BASE/"historique/rekor.csv")
    require(len(rows)==len({r["index"] for r in rows})==1000,"indices Rekor")
    numeric=[]
    pairs=[]
    for r in rows:
        stamp=int(r["integrated_time"])*NS
        before=r["cert_not_before"]
        result=dict(index=r["index"],integration_utc=utc(stamp).isoformat(),
                    debut_validite=before,delta_s=None,delta_h=None)
        if before:
            parsed=c.parse(before,"rekor")
            diff,margin=delay((stamp,NS),parsed)
            result.update(delta_s=diff/NS,delta_h=diff/(3600*NS))
            numeric.append(dict(ns=diff,margin=margin,month=None,
                dimensions=dimensions(dict(integration=stamp,validite=parsed[0]))))
        pairs.append(result)
    require(len(numeric)==944,"dates Rekor")
    return pairs,list(summarize(HIST,"rekor_validite",PAIR,numeric))


def eligible(record):
    return {k:c.parse(record[k]["published"],k) for k in SOURCES if record[k]["status"]=="ok"}


def interval(row,metric):
    times=eligible(row)
    if metric.endswith("_modification"):
        key=metric.split("_")[0]
        updated=row[key]["modified"]
        if key not in times or not updated or updated=="invalide":
            return None
        later=c.parse(updated,key)
        earlier=times[key]
        dims={key:earlier[0],key+"_modification":later[0]}
    else:
        key,base=metric.split("_")
        if key not in times or base not in times:
            return None
        later,earlier=times[key],times[base]
        dims={key:later[0],base:earlier[0]}
    delta,margin=delay(later,earlier)
    return dict(ns=delta,margin=margin,month=row["month"],common=len(times)==3,
                may="ghsa" in times and period(utc(times["ghsa"][0]))=="mai_2022",
                dimensions=dimensions(dims,row["id"]))


def subgroup(values,subset):
    if subset==PAIR:return values
    if subset==TRI:return [v for v in values if v["common"]]
    if subset=="mai_2022":return [v for v in values if v["may"]]
    if subset=="hors_mai_2022":return [v for v in values if not v["may"]]
    if subset=="trois_hors_mai":return [v for v in values if v["common"] and not v["may"]]
    raise ValueError("population inconnue")


def analyze(rows,cohort):
    pairs=[]
    intervals=defaultdict(list)
    metrics=["nvd_osv","ghsa_osv","ghsa_nvd"]
    if cohort==NEW:metrics.extend(k+"_modification"for k in SOURCES)
    for r in rows:
        out=dict(cohorte=cohort,cve=r["id"],ghsa_id=r.get("ghsa_id"),
                 mois_ghsa=r["month"],trois_sources=len(eligible(r))==3)
        for key in SOURCES:
            f=r[key]
            out[key+"_etat"]=f["status"]
            out[key+"_publication"]=f["published"]
            out[key+"_modification"]=f["modified"]
        for metric in metrics:
            x=interval(r,metric)
            if x:intervals[metric].append(x)
            out[metric+"_s"]=x["ns"]/NS if x else None
            out[metric+"_h"]=x["ns"]/(NS*3600) if x else None
        pairs.append(out)
    results,limits=[],[]
    for metric in metrics:
        vals=intervals[metric]
        groups=[PAIR,TRI] if not metric.endswith("_modification") else [PAIR]
        if cohort==HIST and metric=="ghsa_osv":
            groups+=["mai_2022","hors_mai_2022","trois_hors_mai"]
        if cohort==HIST and metric=="nvd_osv":
            groups+=["trois_hors_mai"]
        for name in groups:
            group=subgroup(vals,name)
            results.extend(summarize(cohort,metric,name,group))
        if not metric.endswith("_modification"):
            high=len(rows)-len(vals)
            positive=sum(x["ns"]>0 for x in vals)
            limits.append(dict(cohorte=cohort,ecart=metric,n=len(rows),observes=len(vals),
                indisponibles=high,positifs=positive,
                proportion_min=positive/len(rows) if rows else None,
                proportion_max=(positive+high)/len(rows) if rows else None))
    return pairs,results,limits



def grouped_times(records):
    """États et regroupements, sans interpréter une égalité comme un lien de cause."""
    output=[]
    dates=[]
    def add(cohort,key,identifier,year,stamp,kind,state):
        output.append(dict(cohort=cohort,key=key,year=year,field=kind,status=state))
        if stamp is not None:
            dates.append(dict(cohort=cohort,key=key,year=year,field=kind,ns=stamp))
    for row in records:
        for key in SOURCES:
            x=row[key]
            for field in ("published","modified"):
                date=x[field]
                if field=="published":state=x["status"]
                elif row["cohort"]==HIST:state="non_extrait"
                elif x["status"]!="ok":state="hors_paires"
                elif not date:state="date_absente"
                elif date=="invalide":state="date_invalide"
                else:state="ok"
                ts=c.parse(date,key)[0] if state=="ok" else None
                add(row["cohort"],key,row["id"],row["id"][4:8],ts,field,state)
    for row in c.read_csv(c.BASE/"historique/rekor.csv"):
        before=row["cert_not_before"]
        integ=int(row["integrated_time"])*NS
        d=utc(integ).strftime("%Y")
        add(HIST,"rekor",row["index"],d,integ,"integration","ok")
        add(HIST,"rekor",row["index"],d,c.parse(before,"rekor")[0]if before else None,
            "notBefore","ok" if before else "non_extrait")

    def strata(x):
        return x["cohort"],x["key"],x["field"]
    counts=Counter((*strata(x),label,x["status"]) for x in output for label in (x["year"],"tous"))
    statuses=[dict(cohorte=g,source=k,champ=f,annee_id_ou_integration=y,etat=state,n=n)
              for (g,k,f,y,state),n in sorted(counts.items())]
    clusters=defaultdict(list)
    for x in dates:
        t=utc(x["ns"])
        for granular,unit in (("tous","tous"),("annee",t.strftime("%Y")),
                              ("jour",t.strftime("%Y-%m-%d")),("heure",t.strftime("%H"))):
            clusters[(*strata(x),granular,unit)].append(x["ns"])
    grouped=[]
    for (cohort,key,kind,axis,bucket),stamps in sorted(clusters.items()):
        exact=Counter(stamps)
        seconds=Counter(x//NS for x in stamps)
        days=Counter(utc(x).date().isoformat() for x in stamps)
        grouped.append(dict(cohorte=cohort,source=key,champ=kind,axe=axis,niveau=bucket,
                n=len(stamps),jours_distincts=len(days),max_par_jour=max(days.values()),
                secondes_distinctes=len(seconds),max_par_seconde=max(seconds.values()),
                dates_distinctes=len(exact),max_au_meme_instant=max(exact.values()),
                occurrences_groupees=sum(v for v in exact.values()if v>1)))
    return statuses,grouped


def acquisition(log,frame,sample):
    summary=[]
    for month in c.MONTHS:
        alerts=[x for x in frame if x["month"]==month]
        chosen=[x for x in sample if x["month"]==month]
        cuts=Counter(x["category"]for x in alerts)
        dates=[c.date_utc(x["published"],"ghsa").day for x in chosen]
        summary.append(dict(mois=month,page=len(alerts),
            sans_cle=cuts["sans_cle_unique"],hors_type=cuts["hors_type"],hors_mois=cuts["hors_mois"],
            retrait=cuts["retrait"],sans_date=cuts["sans_date"],historique=cuts["historique"],
            doublon=cuts["doublon"],hors_rang=cuts["hors_rang"],retenu=cuts["retenu"],
            premier_jour=min(dates,default=None),dernier_jour=max(dates,default=None),
            avant_ou_le_7=sum(d<=7 for d in dates)))
    calls=Counter((x["source"],x["state"],str(x["code"]or ""))for x in log)
    status=[dict(source=s,etat=x,http=code,n=n) for (s,x,code),n in sorted(calls.items())]
    return summary,status


def precision(records):
    groups=Counter()
    for rec in records:
        for source in SOURCES:
            data=rec[source]
            for k in ("published","modified"):
                value=data[k]
                if not value or value=="invalide":
                    continue
                zone=c.STAMP.fullmatch(value)[3] or "UTC_suppose"
                groups[rec["cohort"],source,k,zone,c.parse(value,source)[1]]+=1
    return [dict(cohorte=g,source=s,champ=k,fuseau=z,unite_ns=unit,n=count)
            for (g,s,k,z,unit),count in sorted(groups.items())]


def build(folder,dest,partial=False):
    log,frame,sample,manifest=verify_capture(folder,partial=partial)
    previous=old_records()
    recent=new_records(log,sample)
    rekor_pairs,rekor_stats=rekor()
    historical,one,bounds=analyze(previous,HIST)
    current,two,bounds2=analyze(recent,NEW)
    main=[*rekor_stats,*one,*two]
    totals=[x for x in main if x["axe"]=="ensemble"]
    grouped,dates=grouped_times(previous+recent)
    selection,http=acquisition(log,frame,sample)
    dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,rows in [("rekor",rekor_pairs),("historique",historical),("independante",current),
                      ("cohorte",selection),("http",http),("precision",precision(previous+recent)),
                      ("etats",grouped),("regroupements",dates),("resume",totals),
                      ("sensibilites",[x for x in main if x["axe"]!="ensemble"]),
                      ("bornes_positifs",bounds+bounds2)]:
        c.write_csv(dest/(name+".csv"),rows)
    info=dict(protocole="TRG3.0-RQ1-1",etat="partiel" if partial else "clos",cadre=len(frame),
              selection=len(sample),interruption_apres=39,appels_effectues=sum(
                  x["state"]!="non_demande"for x in log),appels_prevus=528,
              appels_non_demandes=528-sum(x["state"]!="non_demande"for x in log),
              premier_appel=log[0]["utc"],dernier_appel=max(x["end_utc"]for x in log if x["end_utc"]),
              journal=c.sha((folder/"observations.jsonl").read_bytes()),
              recu=bool(manifest),comptes={k:dict(Counter(x[k]["status"] for x in recent))for k in SOURCES})
    (dest/"etat.json").write_text(json.dumps(info,ensure_ascii=False,indent=2,sort_keys=True)+"\n")
    import presentation
    presentation.write(dest)
    return info


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--capture",type=Path,default=c.BASE/"capture")
    parser.add_argument("--partiel",action="store_true")
    args=parser.parse_args()
    print(c.encode(build(args.capture,args.destination,partial=args.partiel)))
