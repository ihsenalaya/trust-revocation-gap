"""Read the checked, dual-copy reports only. No cluster or Blob credentials."""
import argparse, csv, hashlib, io, json, math, re, sys, tempfile
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[1] / "results"
DIGEST = "sha256:2b48d4f7331f76712d9d564786b63a29556a931d7f1c66824f9979fd37ff42c9"
PAIRED = "9203267ce778d96b038627648162bfcbbf724ed6efbd00177c7a1d4b7c1b8bd1"
BLOCKS = ("h07", "h09")
LEVELS = ("High", "Medium", "Low")
S = 10**9

def need(ok, label):
    if not ok:
        raise ValueError(label)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def reader(work):
    # Recreate the frozen reader in a temporary directory, including its local AKS31 path.
    sys.path.insert(0, str(HERE))
    import prepare
    existing = work / "a32g1"
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "reader"
        prepare.make(work / "git/experiments/trg-3-1-aks", dest, DIGEST)
        for name in ("review.py", "compare.py", "table.py", "layout.py"):
            need((dest/name).read_bytes() == (existing/name).read_bytes(), "changed reader")
    sys.path.insert(0, str(existing))
    import review, compare, table
    return review, compare, table

def audit(a, slots):
    need(a["verified"] is True and a["same_process"] is True and a["process_start_changed"] is False
         and a["signatures"] == 24 and a["publications"] == 12 and a["verifier"]
         and set(a["events"]) == set(slots) and len(slots) == 12, "signed evidence")
    nominal = a["costs"]["nominal"]
    need(nominal["duration_ns"] == 72*S and nominal["source_errors"] == nominal["collector_failures"] == 0
         and nominal["gets"] == sum(x["gets"] for x in a["classes"].values()), "source cost")
    timing = a["multi"]["timing"]
    need(timing["tau_ns"] == 9*S, "tau")
    for level in LEVELS:
        c = a["classes"][level]
        t = timing["classes"][level]
        events = [a["events"][k] for k,v in slots.items() if v == level]
        need(len(events) == c["n"] == 4 and c["tau_s"] == 9 and c["gaps"] == t["n"]
             and c["max_gap_ns"] == t["gap_ns"]["max"] and c["over_tau"] == t["over_tau"]
             and c["right_missing"] == t["late_breakdown"]["right_censored"], "sampling")
        # Bounds from publication to the first observable API confirmation.
        observed = [e["api_ns"] for e in events if e["api_ns"] is not None]
        censored = [e["censor_lower_ns"] for e in events if e["api_ns"] is None]
        need(len(observed) == c["detected"] and len(censored) == c["censored"]
             and all(0 <= lo <= hi for lo,hi in observed) and all(t >= 0 for t in censored), "timings")
        intervals = observed + [[t, max(t,30*S)] for t in censored]
        need(c["mean_restricted_30s_ns"] == [mean(min(d[i],30*S) for d in intervals) for i in (0,1)],
             "restricted mean")
        for h in (5,10):
            yes = sum(hi <= h*S for _,hi in observed)
            no = sum(lo > h*S for lo,_ in intervals)
            need(c["horizons"][str(h)] == dict(by=yes,later=no,unknown=4-yes-no), "horizon")

def checks(work, block, modules):
    review, compare, table = modules
    src = (RESULTS/"fair/paired.csv").read_bytes().replace(b"\r\n",b"\n")
    need(sha(src) == PAIRED, "reference CSV")
    ref = list(csv.DictReader(io.StringIO(src.decode())))
    need([(r["block"],r["priority"]) for r in ref] == [(b,p) for b in BLOCKS for p in LEVELS], "controls")
    ref = [r for r in ref if r["block"] == block]
    h = review.reader()
    arms = {"hg": compare.history(review.AKS,h)[int(block[1:])]}
    audit(arms["hg"],h.SLOTS)
    files = {v:work/f"a32{v}-{block}-01-revu.json" for v in ("e","f","g")}
    identities = set()
    for v,path in files.items():
        doc = json.loads(path.read_bytes())
        a, = doc["arms"]
        need(doc["block"] == block and doc["budget"] == 120 and doc["copies"] == 2 and
             doc["contract"] == f"adaptive32{v}-hg-v1" and doc["main_series"] is False and
             doc["delay_ns"] == 0 and doc["seconds"] == 72 and doc["pre_count"] == 481 and
             0 <= doc["clock_span_ns"] <= 5000000 and doc["source_pair"] == ref[0]["stimulus"] and
             a["arm"] == "A88"+v.upper() and re.fullmatch("[0-9a-f]{40}",doc["revision"]), "run")
        audit(a,h.SLOTS)
        for pin in (a["archive_sha256"], doc["result_sha256"], doc["opening_sha256"]):
            need(re.fullmatch("[0-9a-f]{64}",pin) and pin not in identities, "duplicate evidence")
            identities.add(pin)
        o = a["overhead"]
        need(o["source_get"] == a["costs"]["nominal"]["gets"] and
             0 < o["peak_get_60s"] <= o["trace_peak_60s"] <= o["trace_peak_72s"] <= o["trace_get"]
             and o["source_get"] <= o["trace_peak_72s"], "peak bounds")
        for width,limit in ((60,120),(72,144)):
            peak = o[f"trace_peak_{width}s"]
            need(o[f"trace_within_{width}s_budget"] is (peak <= limit), "rolling budget")
        if v != "g":
            need(a["archive_sha256"] == ref[0][v+"_archive_sha256"] and
                 doc["result_sha256"] == ref[0][v+"_result_sha256"], "control lineage")
            for key in ("trace_peak_60s","trace_peak_72s","kubernetes_get","kubernetes_total","cpu_s","rss_end_bytes"):
                need(str(o[key]) == ref[0][v+"_"+key], "control costs")
        arms[v] = dict(a, batch_sha256=doc["result_sha256"])
    rows = list(compare.rows([files["g"]],review.AKS,review,table))
    need([r["priority"] for r in rows] == list(LEVELS), "priorities")
    for row,old in zip(rows,ref):
        for k in row:
            if k.startswith("hg_") or k in ("block","priority","stimulus","budget","tau_s"):
                need(str(row[k]) == old[k] if row[k] is not None else old[k] == "", "HG lineage")
        for v,a in arms.items():
            c = a["classes"][row["priority"]]
            source = row if v == "g" else old
            for field in ("gets","over_tau","gaps","right_missing","max_gap_ns","detected","censored"):
                need(c[field] == int(source[v+"_"+field]), "class counts")
            need(c["mean_restricted_30s_ns"] == [float(source[v+"_rmst_"+bound+"_ns"]) for bound in ("lo","hi")],
                 "control mean")
    return arms, rows

def export(arms, rows):
    for row in rows:
        level = row["priority"]
        glo,ghi = arms["g"]["classes"][level]["mean_restricted_30s_ns"]
        for v,a in arms.items():
            c = a["classes"][level]
            lo,hi = c["mean_restricted_30s_ns"]
            d = dict(block=row["block"],priority=level,version=v.upper(),withdrawals=4,
                     **{k:c[k] for k in ("detected","censored","tau_s","over_tau","gaps","right_missing","max_gap_ns","gets")},
                     rmst30_lo_ns=lo,rmst30_hi_ns=hi)
            for h in ("5","10"):
                for key in ("by","later","unknown"):
                    d[key+h] = c["horizons"][h][key]
            l,u = glo-hi,ghi-lo
            d["g_minus_arm_lo_ns"] = None if v=="g" else l
            d["g_minus_arm_hi_ns"] = None if v=="g" else u
            d["direction"] = "" if v=="g" else "faster" if u<0 else "slower" if l>0 else "uncertain"
            cost = a.get("overhead",{})
            extra = dict(source_total=a["costs"]["nominal"]["gets"],signatures=a["signatures"])
            for key in ("peak_get_60s","trace_peak_60s","trace_peak_72s","trace_within_60s_budget",
                        "trace_within_72s_budget","kubernetes_get","kubernetes_total","kubernetes_other_errors",
                        "cpu_s","rss_end_bytes"):
                extra[key] = cost.get(key)
            need(all(v is None or isinstance(v,(float,int)) and math.isfinite(v) for v in extra.values()),
                 "unexpected metric")
            extra["archive_sha256"] = a["archive_sha" if v=="hg" else "archive_sha256"]
            extra["result_sha256"] = a.get("batch_sha256")
            d.update({k:v if level=="High" else None for k,v in extra.items()})
            yield d

def interpret(block, data):
    def secs(x):return f"{x/S:.3f}".replace(".",",")
    def bounds(lo,hi):return f"[{secs(lo)} à {secs(hi)}]"
    def r(d):return bounds(d["rmst30_lo_ns"],d["rmst30_hi_ns"])
    def delta(d):
        value = {"faster":"plus court","slower":"plus long","uncertain":"indéterminé"}[d["direction"]]
        return bounds(d["g_minus_arm_lo_ns"],d["g_minus_arm_hi_ns"])+" "+value
    rows = {(d["priority"],d["version"]):d for d in data}
    lines = [f"# Adaptive88G · {block} · 120 GET/min",
        "",f"[Mesures et empreintes]({block}.csv) · [Paramètres](../../adaptive/hg07/README.md) · [Références](../fair/paired.csv)",
        "","Un bras G de 72 s est comparé aux bras HG, E et F du même stimulus. Les témoins proviennent de sessions antérieures. Les quatre retraits de chaque priorité ne constituent pas quatre répétitions du bloc.",
        "","## Délai moyen restreint à 30 s, en secondes",
        "","| Priorité | HG | E | F | G | G − HG | G − E | G − F |",
        "|---|---|---|---|---|---|---|---|"]
    for p in LEVELS:
        ref = [rows[p,v] for v in ("HG","E","F")]
        lines.append("| "+" | ".join([p,*map(r,ref),r(rows[p,"G"]),*map(delta,ref)])+" |")
    lines += ["","Les bornes mesurent l’incertitude entre la publication et la confirmation API observée. La direction utilise les valeurs non arrondies. Une différence contenant zéro reste indéterminée. Ces intervalles ne sont pas des intervalles de confiance.",
        "","## Détections et échéances de G","","| Priorité | À 5 s | À 10 s | Censures | Intervalles > 9 s | Max. (s) | Bords droits censurés | GET |","|---|---|---|---|---|---|---|---|"]
    for p in LEVELS:
        g=rows[p,"G"]
        lines.append(f"| {p} | {g['by5']}/4 | {g['by10']}/4 | {g['censored']}/4 | {g['over_tau']}/{g['gaps']} | {secs(g['max_gap_ns'])} | {g['right_missing']} | {g['gets']} |")
    lines += ["","Les fractions à 5 et 10 s comptent les détections certaines. Les cas indécidables sont séparés dans le CSV.",
        "","## Coûts par bras","","| Bras | GET sur 72 s nominales | Pic glissant 60 s / 120 | Pic glissant 72 s / 144 | Respect des deux plafonds | Appels Kubernetes | CPU processus (s) | RSS final (octets) |",
        "|---|---|---|---|---|---|---|---|"]
    for v in ("HG","E","F","G"):
        m=rows["High",v]
        ok=None if v=="HG" else ("oui" if m["trace_within_60s_budget"] and m["trace_within_72s_budget"] else "non")
        cells=[v,m["source_total"],m["trace_peak_60s"],m["trace_peak_72s"],ok,m["kubernetes_total"],m["cpu_s"],m["rss_end_bytes"]]
        lines.append("| "+" | ".join("n.d." if c is None else str(c) for c in cells)+" |")
    lines += ["","Les pics incluent les GET du préchauffage et de la fin de trace, sur toutes les fenêtres glissantes semi-ouvertes de 60 et 72 s. Les appels Kubernetes ont un décompte distinct. Le rapport HG ne fournit pas les mêmes pics sur la trace complète. Les totaux du CSV figurent une fois par bras sur la ligne High.",
        "","Le lecteur privé a contrôlé deux copies et 24 signatures par bras. Le [calcul hors ligne](../../adaptive/hg07/report.py) reprend les rapports vérifiés et recalcule les bornes par événement. Les données privées restent nécessaires au rejeu des signatures. Ce contrôle ciblé ne permet aucune conclusion générale sur la stratégie."]
    return "\n".join(lines)+"\n"

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--block",choices=BLOCKS,required=True)
    args=parser.parse_args()
    w=args.work.resolve()
    arms,rows=checks(w,args.block,reader(w))
    data=list(export(arms,rows))
    text=io.StringIO()
    out=csv.DictWriter(text,fieldnames=data[0],lineterminator="\n")
    out.writeheader()
    out.writerows(data)
    folder=RESULTS/"hg07"
    folder.mkdir(exist_ok=True)
    need(not folder.is_symlink() and folder.resolve().parent==RESULTS.resolve(), "results path")
    files={folder/(args.block+".csv"):text.getvalue().encode(),
           folder/(args.block+".md"):interpret(args.block,data).encode()}
    for path,raw in files.items():
        need(not path.is_symlink() and (not path.exists() or path.read_bytes()==raw),"immutable output")
    for path,raw in files.items():
        if not path.exists():
            with path.open("xb") as file:file.write(raw)
        print(path.name,sha(raw))

if __name__=="__main__":
    main()
