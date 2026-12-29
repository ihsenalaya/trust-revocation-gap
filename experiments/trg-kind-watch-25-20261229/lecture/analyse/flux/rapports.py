"""Tableaux P2 recalculés à partir des preuves admises par replay.py."""
import statistics
from collections import defaultdict

ID = ("id","stage","trial","arm","placement")
STRATA = ("phase","stage","arm","placement")
CHECKS = ("planned","attempts","retries","invalid","completed","remaining","ok","failed",
          "censored","exposures","covered","with_target_loss","with_stable_loss",
          "quarantines","direct","indirect_attributed","indeterminate","removed",
          "recovered","attributed_recovered","controls","control_ok")
TIME = ("checkpoint","flow","reference","earliest_ns","latest_ns","lower_ns","upper_ns")
DETAILS = ("probe","event","method","decision_series","policy_uid","request_id","reconcile_id",
           "time_ns","lower_ns","upper_ns","sample_a","sample_b","a_start_ns","a_end_ns",
           "b_start_ns","b_end_ns","repository_revision","realized_revision","client_uid",
           "client_cep_uid","dest_uid","cep_uid","agent_uid")


def select(r, keys):
    return {k:r[k] for k in keys}


def flows(r, names):
    if "incident" in r:return
    for flow in names:
        for period in ("all", "exposure"):
            if period == "exposure" and not r.get("window"):
                continue
            obj = r["probes" if period=="all" else "window"][flow]
            yield dict(**select(r, ID), flow=flow, period=period,
                       **select(obj,("n","cpu_ns","request_time_ns","median_period_ns",
                                     "max_period_ns","cadence_breaks")),
                       coverage=obj.get("coverage"), errors=obj["n"]-obj["counts"].get("OK",0),
                       **obj["counts"])


def timeline(r):
    if "incident" in r:return
    if r["t0"] is None:
        return
    lo,hi = r["t0"]
    def row(name, pair, ref=None, flow=None, relative=False):
        a,b = pair
        if relative:
            a,b = a+hi,b+lo
        return dict(**select(r,ID), checkpoint=name, flow=flow, reference=ref, earliest_ns=a,
                    latest_ns=b, lower_ns=0 if name=="t0" else a-hi,
                    upper_ns=0 if name=="t0" else b-lo)
    src, policy = r["source"], r["policy"]
    yield row("read_before",src["before_ns"],src["before"])
    yield row("t0",r["t0"],src.get("revoke_id"))
    if src["revoked"]:
        yield row("issued",[src["issued_ns"],src["issued_ns"]+999])
        yield row("committed",[src["committed_ns"]]*2)
    yield row("read_after",src["read_ns"],src["after"])
    if policy:
        yield row("decision",[policy["decision_ns"]]*2,policy["reconcile_id"])
        for name in ("label","post","creation"):
            yield row(name,policy[name+"_ns"],policy["uid"])
    for key in ("first_loss","first_attributed_failure"):
        if r[key]:
            yield row(key,r[key]["elapsed_ns"],r[key]["probe"],"target",True)
    for key in ("loss_confirmation","attribution"):
        if r[key]:
            fifth=r[key]["fifth"]
            yield row(key,fifth["elapsed_ns"],fifth["probe"],"target",True)
    if r.get("applied_by_ns") is not None:
        yield row("first_attributed_event",[r["applied_by_ns"]]*2,policy["uid"],"target")
    yield row("after",[r["after_ns"]]*2)
    if r["removal_ns"]:
        d0,d1=r["removal_ns"]
        yield row("removed",[d0,d1],policy["uid"])
        for flow,restoration in r["recovery"].items():
            if restoration:
                a,b=restoration["elapsed_ns"]
                yield row("recovered",[d1+a,d0+b],restoration["probes"][-1],flow)
    yield row("stop",[r["stop_ns"]]*2)


def links(r):
    if "incident" in r:return
    p = r["policy"] or {}
    used = {pair["event"] for pair in (r["attribution"] or {}).get("pairs",[])}
    used.update(pair["event"] for pair in r.get("transmissions",[]))
    for pair in r.get("paired_denials",[])+r.get("paired_transmissions",[]):
        low,high=pair["elapsed_ns"]
        result=dict(**select(r,ID),**select(pair,("probe","event","time_ns")),
                    method=pair["method"], lower_ns=low, upper_ns=high,
                    decision_series=pair["event"] in used,
                    **select(pair,("client_uid","client_cep_uid","dest_uid","cep_uid","agent_uid")),
                    request_id=p.get("request_id"), reconcile_id=p.get("reconcile_id"),
                    policy_uid=pair.get("policy_uid"))
        if pair["method"] in ("direct","independent","forwarded"):
            i,j=pair["sample_indices"]
            (a,b),(c,d)=pair["brackets_ns"]
            result.update(method="indirect_attributed" if pair["method"]=="independent" else pair["method"],
                          sample_a=i,sample_b=j,a_start_ns=a,a_end_ns=b,
                          b_start_ns=c,b_end_ns=d,repository_revision=pair["repository_revision"],
                          realized_revision=pair["realized_revision"])
        yield result


def group_data(records,summary,plan):
    planned=defaultdict(int)
    pilots=(1,) if summary["phase"]=="instrument" else (1,4)
    for slot in plan:
        key=slot["arm"],slot["placement"]
        planned[("main",*key)] += 1
        if slot["trial"] in pilots:
            planned[("pilot",*key)] += 1
    for (stage,arm,where),n in sorted(planned.items(),reverse=True):
        rows=[r for r in records if (r["stage"],r["arm"],r["placement"])==(stage,arm,where)]
        closed=[r for r in rows if r["status"]!="invalid"]
        observed=[r for r in closed if r["t0"] is not None]
        positive=[r for r in observed if r["arm"]=="quarantine"]
        negative=[r for r in observed if r["arm"]=="control"]
        removed=[r for r in positive if r["removal_ns"]]
        restored=[r for r in removed if r["recovery"] and all(r["recovery"].values())]
        fields=dict(phase=summary["phase"],stage=stage,arm=arm,placement=where)
        counts=dict(planned=n,attempts=len(rows),retries=sum(r["retry_of"] is not None for r in rows),
                    invalid=len(rows)-len(closed),completed=len(closed),remaining=n-len(closed),
                    **{k:sum(r["status"]==k for r in closed) for k in ("ok","failed","censored")},
                    exposures=len(observed),covered=sum(not r["gaps"] for r in observed),
                    with_target_loss=sum(any(r["window"]["target"]["counts"].get(k,0)
                                         for k in ("TIMEOUT","REFUSED")) for r in observed),
                    with_stable_loss=sum(bool(r["loss_confirmation"]) for r in positive),
                    quarantines=len(positive),
                    **{k:sum(r["attribution_mode"]==k for r in positive)
                       for k in ("direct","indirect_attributed","indeterminate")},
                    removed=len(removed),recovered=len(restored),
                    attributed_recovered=sum(bool(r["attribution"]) for r in restored),
                    controls=len(negative),control_ok=sum(r["status"]=="ok" for r in negative))
        yield fields,counts,positive


def intervals(positive):
    """Les quantiles sont calculés sur les essais avec observation du jalon."""
    for checkpoint in ("creation","first_loss","loss_confirmation","first_attributed_failure",
                       "attribution","recovered"):
        reference="removal" if checkpoint=="recovered" else "t0"
        eligible=positive if reference=="t0" else [r for r in positive if r["removal_ns"]]
        values=[]
        for r in eligible:
            if checkpoint=="creation":
                if r["policy"]:
                    values.append(r["policy"]["elapsed_ns"])
            elif checkpoint=="recovered":
                if r["recovery"] and all(r["recovery"].values()):
                    values.append([max(v["elapsed_ns"][i] for v in r["recovery"].values()) for i in (0,1)])
            elif r[checkpoint]:
                hit=r[checkpoint]
                values.append(hit.get("fifth",hit)["elapsed_ns"])
        lo,hi=(statistics.median(v[i] for v in values) if values else None for i in (0,1))
        yield dict(checkpoint=checkpoint,reference=reference,eligible=len(eligible),measured=len(values),
                   unmeasured=len(eligible)-len(values),lower_median_ns=lo,upper_median_ns=hi)


def fraction(k,n):
    return f"{k}/{n}" if n else "—"


def report(summary,records,strata):
    instrument=summary["phase"]=="instrument"
    lines=["# P2 · "+("Contrôle instrumental 2.5" if instrument else "Acquisition 2.5"),""]
    if instrument:
        lines.append("Le contrôle instrumental porte uniquement sur le pilote 01. Il reste à part des qualifications et des 40 emplacements principaux.")
    else:
        lines.append("Seules les nouvelles tentatives de la phase d’acquisition 2.5 figurent ici. Les deux pilotes précèdent le plan principal.")
    count_ok=sum(r["stage"]=="pilot" and r["status"]=="ok" for r in records)
    metric="Contrôle instrumental réussi" if instrument else "Pilotes qualifiés"
    lines += ["",f"{metric} — {count_ok}/{summary['pilot']['planned']}. "
              f"Emplacements principaux clos — {summary['main']['completed']}/{summary['main']['planned']}."]
    if not instrument:
        lines.append("Les deux qualifications requises sont acquises." if summary["available"]
                     else "La série principale reste bloquée tant que les deux qualifications ne sont pas acquises.")
    lines.extend(["","Le rejeu public a retrouvé les verdicts et les observations des "+str(len(records))+
                  " tentatives exportées." if records else "Cette phase ne contient aucune tentative.",
                  "Les versions antérieures sont exclues de tous les décomptes. Le tiret indique un dénominateur nul.",
                  "","## Couverture et attribution","",
                  "| Phase | Bras | Placement | Clos / prévus | Invalides / tentatives | Reprises / tentatives | Échecs / clos | Censures / clos |",
                  "|---|---|---|---:|---:|---:|---:|---:|"])
    for s in strata:
        row=[s["stage"],s["arm"],s["placement"]]
        row += [fraction(s[x],s[y]) for x,y in (
            ("completed","planned"),("invalid","attempts"),("retries","attempts"),
            ("failed","completed"),("censored","completed"))]
        lines.append("| "+" | ".join(row)+" |")
    lines.extend(["","| Phase | Bras | Placement | Pertes / expositions | Séries de cinq | Directes | Indirectes | Indéterminées | Rétablies / retraits | Attribution et retour | Témoins conformes |",
                  "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"])
    for s in strata:
        row=[s["stage"],s["arm"],s["placement"],fraction(s["with_target_loss"],s["exposures"])]
        row += [fraction(s[x],s["quarantines"]) for x in ("with_stable_loss","direct","indirect_attributed","indeterminate")]
        row += [fraction(s["recovered"],s["removed"]),fraction(s["attributed_recovered"],s["quarantines"]),
                fraction(s["control_ok"],s["controls"])]
        lines.append("| "+" | ".join(row)+" |")
    lines += ["","Une perte correspond à au moins un refus ou délai dépassé sur le flux cible. "
              "Les séries, le mode d’attribution et la combinaison attribution avec retour ont pour dénominateur les quarantaines déclenchées. "
              "La restauration exige cinq succès consécutifs sur chacun des quatre flux en 15 s après le retrait.",
              "","Une attribution directe exige cinq rejets consécutifs liés directement à la règle et chacun encadré par deux réalisations conformes. "
              "Une série de cinq rejets liés à la règle dont au moins un repose sur la chaîne indépendante sans identifiant direct est classée indirecte. "
              "Toutes les autres quarantaines restent indéterminées, y compris si la connectivité disparaît puis revient. "
              "Un témoin conforme exige la continuité des quatre flux et au moins cinq sondes de la cible associées à des transmissions encadrées, sans rejet observé.",
              "","## Tentatives","","| Alias | Phase | N° | Reprise de | Statut | Verdict | Attribution | Restauration |",
              "|---|---|---:|---|---|---|---|---|"]
    for r in records:
        restored=r.get("recovery")
        lines.append("| "+" | ".join([r["id"],r["stage"],str(r["trial"]),r["retry_of"] or "—",r["status"],
                     r["p2"] or r.get("reason","—"),r["attribution_mode"],
                     fraction(sum(bool(v) for v in restored.values()),4) if restored else "—"])+" |")
    for r in records:
        missing=r.get("continuity",{}).get("shortfalls_ns",{})
        if missing:
            raw=r["raw_visibility"]
            gaps=" et ".join(f"{n/1e6:.6f} ms pour {k}".replace(".",",") for k,n in missing.items())
            lines.extend(["",f"**Suivi incomplet de {r['id']}.** Il manque {gaps} en fin de fenêtre. "
                          f"Le rejeu reproduit le motif `lifecycle:ValueError`. Sur {raw['dropped']} rejets bruts, "
                          f"{raw['direct']} portent une correspondance directe et {raw['independent']} une correspondance indirecte locale. "
                          f"La fenêtre contient aussi {raw['forwarded']} transmissions. La continuité insuffisante exclut "
                          "tous les appariements causaux. La perte et les sondes de retour restent documentées."])
    lines.extend(["","## Mesures et preuves","",
                  "Les [temps par strate](times.csv) donnent les bornes médianes de chaque délai en nanosecondes, le nombre de mesures et le dénominateur admissible. "
                  "Le délai court depuis le déclenchement, sauf le retour des quatre flux, mesuré depuis le retrait. "
                  "Les délais manquants demeurent séparés. Les médianes ne portent que sur les jalons observés. "
                  "Le cinquième échec de sonde date la confirmation d’une perte. La confirmation d’attribution exige cinq échecs consécutifs appariés à cinq paquets distincts.",
                  "","[Décomptes par bras et placement](strata.csv) · [Tentatives](attempts.csv) · "
                  "[Quatre flux](flows.csv) · [Chronologie](timeline.csv) · [Chaîne d’attribution](links.csv) · "
                  "[Preuves rejouées](proofs.jsonl) · [Plan principal restant](missing.csv)",""])
    return "\n".join(lines)


def write(dest,records,summary,plan,flow_names,codes,csv):
    groups=list(group_data(records,summary,plan))
    strata=[dict(fields,**counts) for fields,counts,_ in groups]
    csv(dest,"strata.csv",STRATA+CHECKS,strata)
    csv(dest,"flows.csv",ID+("flow","period","n","cpu_ns","request_time_ns","median_period_ns",
        "max_period_ns","cadence_breaks","coverage","errors")+codes,
        (dict(dict.fromkeys(codes,0),**entry) for r in records for entry in flows(r,flow_names)))
    csv(dest,"timeline.csv",ID+TIME,(entry for r in records for entry in timeline(r)))
    csv(dest,"links.csv",ID+DETAILS,(entry for r in records for entry in links(r)))
    csv(dest,"times.csv",STRATA+("checkpoint","reference","eligible","measured","unmeasured",
        "lower_median_ns","upper_median_ns"),(dict(fields,**event) for fields,_,positive in groups
            if fields["arm"]=="quarantine" for event in intervals(positive)))
    (dest/"P2.md").write_text(report(summary,records,strata),encoding="utf-8")
