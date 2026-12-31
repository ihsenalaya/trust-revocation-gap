"""Cumul public des seules paires nominales HTTP04 déjà exportées et vérifiées."""
import argparse
import csv
from decimal import Decimal
import io
from pathlib import Path
import re
import statistics
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"neuvector"))
import http_plan as H
from plan import pack,decode,require,sha

ARMS=("TRG32","NeuVector")
FLOWS=("target","target_health","witness","witness_health")
STAGES={"before":20,"during":240,"after":60}
UNITS=("decision","agent","controller","enforcer","adapter")
TIMES=("last_ok","stable_start","confirmed","recovery")
BOOL={"baseline_ok","restored","stable_censored"}
SHA={"plan_sha256","raw_sha256","projection_sha256"}
TEXT={"phase","arm","placement","stimulus","verdict","attribution","counted"}
DECISION={"decision_after_signal_ns","post_decision_n","post_decision_ok","loss_before_decision",
          "returns_after_confirmation","nv_dispatch_ns","nv_observed_ns"}|{m+"_"+b+"_ns" for m in TIMES for b in ("lo","hi")}
NUM=DECISION|{"pair","order","filter_observations","engine_cpu_ns","engine_peak_rss_bytes",
    "adapter_cpu_ns","adapter_peak_rss_bytes","total_cpu_ns","peak_sum_rss_bytes"}
NUM.update(u+"_"+k for u in UNITS for k in ("processes","containers"))
NUM.update(f+"_"+p+"_"+k for f in FLOWS for p in STAGES for k in ("n","ok"))
NUM.update(f+"_connect_timeout" for f in FLOWS)
VERDICTS=("PASS","FAIL","CENSORED","INCONCLUSIVE")
NA="N/A"

def total(row,flow):
    return sum(row[flow+"_"+stage+"_ok"] for stage in STAGES)

def validate(raw,pos,pin):
    require(None not in raw and None not in raw.values(),"colonnes")
    require(raw["phase"]=="comparison" and raw["counted"]=="True" and raw["plan_sha256"]==pin,"phase ou plan")
    require(all(raw[k]==str(pos[k]) for k in ("pair","order","arm","stimulus","placement")),"affectation")
    require(all(re.fullmatch("[0-9a-f]{64}",raw[k]) for k in SHA),"empreinte")
    require(raw["verdict"] in VERDICTS and raw["attribution"]=="INCONCLUSIVE","verdict")
    r=dict(raw)
    for k in BOOL:
        require(r[k] in ("True","False",""),"booléen")
        r[k]=None if not r[k] else r[k]=="True"
    for k in NUM:
        require(r[k]=="" or re.fullmatch(r"-?\d{1,20}",r[k]),"nombre")
        r[k]=int(r[k]) if r[k] else None
    for flow in FLOWS:
        for stage,n in STAGES.items():
            base=flow+"_"+stage
            require(r[base+"_n"]==n and 0<=r[base+"_ok"]<=n,"dénominateur")
        require(0<=r[flow+"_connect_timeout"]<=320-total(r,flow),"expirations")
    require(r["baseline_ok"]==all(r[f+"_before_ok"]==20 for f in FLOWS),"référence")
    active=r["stimulus"]=="quarantine"
    nv=r["arm"]=="NeuVector"
    require(0<=r["filter_observations"]<=161,"filtrage")
    if not active:
        require(all(r[k] is None for k in DECISION|{"restored","stable_censored"}) and
                not r["filter_observations"],"témoin")
    else:
        require(r["decision_after_signal_ns"]>=0 and 0<=r["post_decision_ok"]<=r["post_decision_n"]<=240 and
                r["post_decision_ok"]<=r["target_during_ok"] and
                0<=r["loss_before_decision"]<=240-r["post_decision_n"],"décision")
        require(all((r[k] is not None)==nv for k in ("nv_dispatch_ns","nv_observed_ns")),"pont")
        stable=r["stable_censored"] is False
        require(r["stable_censored"] is not None and r["restored"] is not None and
                (r["returns_after_confirmation"] is not None)==stable,"statut")
        for key,present in (("last_ok",r["post_decision_ok"]>0),("stable_start",stable),
                            ("confirmed",stable),("recovery",r["restored"])):
            lo,hi=r[key+"_lo_ns"],r[key+"_hi_ns"]
            require((lo is not None)==(hi is not None)==present and (not present or lo<=hi),"bornes")
    if r["verdict"]=="PASS":
        require(r["baseline_ok"] and all(total(r,k)==320 for k in FLOWS[1:]) and
                (r["restored"] and not r["stable_censored"] and r["returns_after_confirmation"]==0 and
                 not r["loss_before_decision"] if active else total(r,"target")==320),"succès incohérent")
    expected={"decision","controller","enforcer","adapter"} if nv else {"decision","agent"}
    for unit in UNITS:
        n,m=r[unit+"_processes"],r[unit+"_containers"]
        require((0<m<=n) if unit in expected else n is None and m is None,"périmètre")
    ac,am=r["adapter_cpu_ns"],r["adapter_peak_rss_bytes"]
    require((ac>=0 and am>0 and r["adapter_processes"]==1 and r["enforcer_containers"]==2)
            if nv else ac is None and am is None,"adaptateur")
    require(0<=r["engine_cpu_ns"] and r["total_cpu_ns"]==r["engine_cpu_ns"]+(ac if nv else 0)
            and 0<r["engine_peak_rss_bytes"]<=r["peak_sum_rss_bytes"]<=r["engine_peak_rss_bytes"]+(am if nv else 0),
            "comptabilité")
    return r

def read_pairs(paths):
    plan=H.plan()
    require(plan==decode((Path(H.__file__).parent/"http_plan.json").read_bytes()),"plan")
    pin=sha(pack(plan))
    seen=set()
    pairs={}
    for path in paths:
        match=re.fullmatch(r"comparison-0([1-8])\.csv",path.name)
        require(match is not None,"nom ou phase")
        n=int(match[1])
        require(n not in pairs and path.stat().st_size<=65536,"paire en double ou taille")
        data=path.read_bytes()
        require(Path(str(path)+".sha256").read_bytes()==(sha(data)+"  "+path.name+"\n").encode(),"somme")
        reader=csv.DictReader(io.StringIO(data.decode("utf-8")),strict=True)
        names=reader.fieldnames or []
        require(len(names)==len(set(names)) and set(names)==TEXT|BOOL|SHA|NUM,"schéma")
        entries=list(reader)
        require(len(entries)==2,"paire incomplète")
        assigned=[x for x in plan["positions"] if x["pair"]==n]
        rows=[validate(r,p,pin) for r,p in zip(entries,assigned)]
        for row in rows:
            for key in ("raw_sha256","projection_sha256"):
                require(row[key] not in seen,"preuve réutilisée")
                seen.add(row[key])
        pairs[n]={row["arm"]:row for row in rows}
    return [pairs[n] for n in sorted(pairs)]

def decimal(value,scale=1,sign=False):
    text=format(Decimal(str(value))/Decimal(scale),"+.3f" if sign else ".3f")
    return text.replace(".",",")

def interval(pair,metric):
    t,n=(pair[k] for k in ARMS)
    if "INCONCLUSIVE" in (t["verdict"],n["verdict"]):return None
    lo,hi=metric+"_lo_ns",metric+"_hi_ns"
    if t[lo] is None or n[lo] is None:return None
    return n[lo]-t[hi],n[hi]-t[lo]

def grouped_interval(group,key):
    valid=[d for pair in group if (d:=interval(pair,key)) is not None]
    if not valid:return NA
    a,b=(statistics.median(v) for v in zip(*valid))
    # Round outwards to whole milliseconds, including negative values.
    return f"[{int(a//10**6):+d}, {-int(-b//10**6):+d}] ({len(valid)}/{len(group)})"

def report(pairs):
    require(1<=len(pairs)<=8,"aucune paire nominale")
    lines=["# HTTP04 — comparaison nominale", "",
           f"**{len(pairs)}/8 paires** dans les fichiers fournis. Qualifications exclues. Une paire comporte deux bras successifs.",
           "", "## Observations par bras", "",
           "| Paire | Signal | Placement | Bras | Verdict | Cible sous signal | Cible après décision | Santé locale cible | Témoin distant | Témoin local | Retour |",
           "|---|---|---|---|---|---:|---:|---:|---:|---:|---|"]
    def row(*values):
        lines.append("| "+" | ".join(map(str,values))+" |")
    groups={}
    for p in pairs:
        first=min(p.values(),key=lambda x:x["order"])
        label="Retrait" if first["stimulus"]=="quarantine" else "Témoin"
        groups.setdefault((label,first["placement"]),[]).append(p)
        link=f"[{first['pair']:02}](comparison-{first['pair']:02}.csv)"
        for r in sorted(p.values(),key=lambda x:x["order"]):
            decision=NA if not r["post_decision_n"] else f"{r['post_decision_ok']}/{r['post_decision_n']}"
            restored=NA if r["restored"] is None else ("oui" if r["restored"] else "non")
            row(link,label,r["placement"],r["arm"],r["verdict"],f"{r['target_during_ok']}/240",decision,
                *(f"{total(r,k)}/320" for k in FLOWS[1:]),restored)
    lines.extend(["","Les fractions comptent les réponses réussies. Les 240 créneaux centraux durent 60 s. La colonne après décision se limite aux requêtes de ces créneaux commencées avec certitude après le retrait signé. Les trois contrôles couvrent 80 s. Le retour exige cinq réponses distantes consécutives après réautorisation. N/A indique une mesure inapplicable ou sans observation admissible.",
        "","## Écarts appariés par signal et placement","",
        "Médianes des différences NeuVector moins TRG32 calculées dans chaque paire. Les délais en millisecondes donnent les médianes des bornes inférieure et supérieure, avec le nombre de paires disponibles. Ce sont des bornes de mesure. Les temps censurés ou inconclusifs restent absents des écarts correspondants.",
        "","| Signal | Placement | Paires | Δ succès cible /240 | Δ début stable (ms) | Δ confirmation (ms) | Δ retour (ms) | Δ CPU (s) | Δ pic RSS (Mio) |",
        "|---|---|---:|---:|---|---|---|---:|---:|"])
    for (signal,place),group in sorted(groups.items()):
        def diff(field):
            return statistics.median(p["NeuVector"][field]-p["TRG32"][field] for p in group)
        row(signal,place,len(group),format(diff("target_during_ok"),"+g").replace(".",","),
            *(grouped_interval(group,k) for k in ("stable_start","confirmed","recovery")),
            decimal(diff("total_cpu_ns"),10**9,True),decimal(diff("peak_sum_rss_bytes"),2**20,True))
    lines.extend(["","## Verdicts et coûts par bras","",
           "| Signal | Placement | Bras | PASS / FAIL / CENSORED / INCONCLUSIVE | Pertes locales cible | Pertes témoins | Retours | CPU total (s) | Pic RSS (Mio) | CPU pont (s) | Pic RSS pont (Mio) |",
           "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|"])
    for (signal,place),group in sorted(groups.items()):
        for arm in ARMS:
            rows=[p[arm] for p in group]
            def cost(k,scale):
                values=[r[k] for r in rows if r[k] is not None]
                return decimal(statistics.median(values),scale) if values else NA
            def losses(keys):
                return f"{sum(320-total(r,k) for r in rows for k in keys)}/{320*len(rows)*len(keys)}"
            row(signal,place,arm," / ".join(str(sum(r["verdict"]==v for r in rows)) for v in VERDICTS),
                losses(("target_health",)),losses(("witness","witness_health")),
                NA if signal=="Témoin" else f"{sum(r['restored'] for r in rows)}/{len(rows)}",
                cost("total_cpu_ns",10**9),cost("peak_sum_rss_bytes",2**20),
                cost("adapter_cpu_ns",10**9),cost("adapter_peak_rss_bytes",2**20))
    lines.extend(["","Les coûts sont les médianes des temps CPU cumulés et pics de somme des RSS sur 80 s. TRG32 inclut décision et application cible avec agent embarqué. NeuVector inclut décision, contrôleur, deux Enforcers et pont, hors application cible. Le pont est déjà compris dans le total. Les pics séparés ne s'additionnent pas.",
           "","Ces écarts descriptifs portent sur des périmètres différents et incluent l'activité de fond. L'attribution paquet par paquet reste indéterminée. Le cumul vérifie les empreintes des CSV et les doublons de preuves. La vérification des identités entre paires exige le registre privé."])
    return "\n".join(lines)+"\n"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("csv",type=Path,nargs="*")
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--out",type=Path)
    mode.add_argument("--check",type=Path)
    args=p.parse_args()
    paths=args.csv or sorted(HERE.glob("comparison-*.csv"))
    if not paths:
        print("Aucune paire nominale disponible.",file=sys.stderr)
        return 2
    try:
        data=report(read_pairs(paths)).encode("utf-8")
        if args.check:require(args.check.read_bytes()==data,"bilan différent")
        elif args.out:
            with args.out.open("xb") as f:f.write(data)
        else:sys.stdout.buffer.write(data)
    except (OSError,ValueError,TypeError,KeyError,csv.Error) as exc:
        print("Bilan refusé — "+type(exc).__name__,file=sys.stderr)
        return 3
    return 0

if __name__=="__main__":sys.exit(main())
