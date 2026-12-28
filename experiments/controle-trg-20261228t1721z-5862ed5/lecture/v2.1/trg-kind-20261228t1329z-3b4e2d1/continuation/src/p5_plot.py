"""Offline P5 summaries and French SVG. Only complete pairs enter this contrast.

Example:
    from src import p5, p5_plot
    s = p5_plot.summarize(p5.analyze(rows, accelerated=True))
    chart = p5_plot.svg(s)
"""
from html import escape
from itertools import chain
import math
import random

if __package__:
    from . import p5
else:
    import p5

QUANTILES = (("q1", .25), ("median", .50), ("q3", .75))
REPS = 5000
CLASSES = {"High": "Élevée", "Medium": "Moyenne", "Low": "Faible"}
COLORS = {"PeriodicUniform": "#225c83", "Adaptive": "#b34e22"}


def _quantile(sorted_values, fraction):
    """Type 7 interpolation, including open right endpoints (+Inf)."""
    if not sorted_values:
        return None
    h = (len(sorted_values)-1) * fraction
    j = int(h)
    if h == j or math.isinf(sorted_values[j]):
        return sorted_values[j]
    return (1-(h-j))*sorted_values[j] + (h-j)*sorted_values[j+1]


def _bounds(low, high):
    return [x if x is not None and math.isfinite(x) else None for x in (low, high)]


def _ci(lower, upper):
    if not lower:
        return None
    return _bounds(_quantile(sorted(lower), .025), _quantile(sorted(upper), .975))


def _mean(values):
    return math.fsum(values)/len(values) if values else None


def _sample_sums(values, draws):
    get = values.__getitem__
    return [sum(map(get, indices)) for indices in draws]


def _summarize_cell(arms, cls, draws):
    cells = [arm["classes"][cls] for arm in arms]
    n = len(arms)
    counts = [cell["source_requests"] for cell in cells]
    all_counts = [arm["requests"] for arm in arms]
    rates = [n_req * a["source_cpm"] / a["requests"] if a["requests"] else 0.0
             for n_req, a in zip(counts, arms)]
    raw = [c["records"] for c in cells]
    records = list(chain.from_iterable(raw))
    size = len(records)
    p5.require(all(len(block)==4 for block in raw), "expected four artifacts per class and arm")
    tau = {o["tau_s"] for o in records}
    p5.require(len(tau) <= 1, "inconsistent tau within cell")
    censored = sum(c["censored"] for c in cells)
    p5.require(censored == sum(o["delay_bounds_s"] is None for o in records),
               "inconsistent censoring")
    # Each censored event is known not to have been detected through the final horizon.
    # This is a conservative lower bound. No replacement by a sampled latency.
    endpoints = []
    for side in (0, 1):
        extreme = max(p5.HORIZONS) if side == 0 else math.inf
        endpoints.append([[o["delay_bounds_s"][side] if o["delay_bounds_s"] is not None
                           else extreme for o in block] for block in raw])
    ordered = [sorted(chain.from_iterable(blocks)) for blocks in endpoints]
    quantiles = {label: dict(bounds=_bounds(*(_quantile(x, f) for x in ordered)))
                 for label, f in QUANTILES}
    boot = {label: ([], []) for label, _ in QUANTILES}
    for side in (0, 1):
        get = endpoints[side].__getitem__
        for draw in draws:
            data = sorted(chain.from_iterable(map(get, draw)))
            for label, f in QUANTILES:
                boot[label][side].append(_quantile(data, f))
    for label, _ in QUANTILES:
        quantiles[label]["ci95"] = _ci(*boot[label])
    q1, q3 = quantiles["q1"]["bounds"], quantiles["q3"]["bounds"]
    quantiles["iqr_bounds"] = [
        max(0.0, q3[0]-q1[1]) if q3[0] is not None and q1[1] is not None else None,
        q3[1]-q1[0] if q3[1] is not None and q1[0] is not None else None]
    horizons = {}
    for h in p5.HORIZONS:
        rows = [c["horizons"].get(h, c["horizons"].get(str(h))) for c in cells]
        totals = {flag:sum(z[flag] for z in rows) for flag in ("yes", "no", "unknown")}
        p5.require(sum(totals.values())==size, "inconsistent horizon denominator")
        lower = [z["yes"] for z in rows]
        upper = [z["yes"]+z["unknown"] for z in rows]
        rate_ci = _ci(*([total/size for total in _sample_sums(v, draws)] for v in (lower, upper)))
        horizons[h] = dict(totals, n=size, rate_bounds=[sum(lower)/size, sum(upper)/size]
                           if size else [None,None], ci95=rate_ci)
    rate_boot = [v/n for v in _sample_sums(rates, draws)]
    share_boot = [x/y for x, y in zip(_sample_sums(counts, draws), _sample_sums(all_counts, draws)) if y]
    gaps = sum(c["gaps"] for c in cells)
    tau_misses = sum(c["over_tau"] for c in cells)
    misses = sum(c["over_20"] for c in cells)
    return dict(pairs=n, n=size, detected=size-censored, censored=censored,
                latency_s=quantiles, horizons=horizons, source_requests=sum(counts),
                all_requests=sum(all_counts), source_cpm=_mean(rates),
                source_cpm_ci95=_ci(rate_boot, rate_boot),
                share=sum(counts)/sum(all_counts) if sum(all_counts) else None,
                share_ci95=_ci(share_boot, share_boot) if len(share_boot)==len(draws) else None,
                tau_s=next(iter(tau), None), gaps=gaps, over_tau=tau_misses, over_20=misses,
                over_tau_rate=tau_misses/gaps if gaps else None,
                over_20_rate=misses/gaps if gaps else None,
                max_gap_s=max((c["max_gap_s"] for c in cells), default=None),
                open_final_gaps=sum(o.get("last_gap_lower_bound",False) for o in records))


def summarize(analysis):
    """By budget, class and arm. Bootstrap replicates use the same pair indices throughout."""
    by_id = {a["attempt_id"]:a for a in analysis["arms"]}
    p5.require(len(by_id)==len(analysis["arms"]), "duplicate attempt")
    out = dict(budgets={}, invalid_attempts=len(analysis["invalid"]),
               method=dict(seed=p5.SEED, bootstrap_pairs=REPS, min_pairs_ci=10,
                           quantile="type 7", ci="pointwise percentile envelope of lower/upper bounds",
                           right_censoring_lower_s=max(p5.HORIZONS)))
    for key, cell in analysis["budgets"].items():
        budget = int(key)
        selected = {name:[] for name in p5.STRATEGIES}
        seen = set()
        for pair in cell["pairs"]:
            pid = pair["pair_id"]
            p5.require(pid not in seen and len(pair["attempts"])==2, "duplicate or incomplete pair")
            seen.add(pid)
            arms = [by_id[ident] for ident in pair["attempts"]]
            p5.require({a["strategy"] for a in arms}==set(selected), "strategy mismatch")
            for arm in arms:
                p5.require(arm["budget_cpm"]==budget and arm["pair_id"]==pid, "pair mismatch")
                selected[arm["strategy"]].append(arm)
        n = len(seen)
        p5.require(n==cell["observed_pairs"], "bad pair denominator")
        rng = random.Random(f"trg.p5.bootstrap.v1:{p5.SEED}:{budget}")
        draws = [rng.choices(range(n), k=n) for _ in range(REPS)] if n>=10 else []
        classes = {cls:{s:_summarize_cell(arms, cls, draws) for s,arms in selected.items()}
                   for cls in CLASSES}
        out["budgets"][budget] = dict(
            planned_pairs=cell["planned_pairs"], observed_pairs=n, classes=classes,
            unmatched_pairs=len(cell["unmatched"]), comparable_rates=cell["comparable_rates"],
            relative_gap=cell["relative_gap"], dispersion=cell["dispersion"],
            source_cpm_by_strategy=cell["source_cpm_by_strategy"],
            contrast_adaptive_minus_uniform_s=cell["contrast_adaptive_minus_uniform_s"])
    return out


def _fmt(number, digits=1):
    if number is None:
        return "—"
    return f"{number:.{digits}f}".replace(".", ",")


def _range(bounds):
    low, high = bounds
    if low is None:
        return "—"
    if high is None:
        return "≥ " + _fmt(low, 2)
    if low == high:
        return _fmt(low, 2)
    return f"{_fmt(low,2)} – {_fmt(high,2)}"


def _scale(values):
    maximum = max((x for x in values if x is not None), default=0)
    if maximum <= 0:
        return 1
    step = 10 ** math.floor(math.log10(maximum))
    return math.ceil(maximum/step*2)*step/2


def svg(summary):
    """Standalone SVG. Costs and delays share the same scale across budget panels."""
    panels = sorted(summary["budgets"].items(), key=lambda p:int(p[0]))
    rows = [r for _, data in panels for c in data["classes"].values() for r in c.values()]
    cost_max = _scale(r["source_cpm"] for r in rows)
    lag_max = _scale(v for r in rows for k in ("bounds","ci95")
                     for v in r["latency_s"]["median"][k] or [])
    width = 1220
    height = 114 + 358*len(panels) + 101
    ink, faint, line = "#162c39", "#476270", "#d9e3e7"
    pieces = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
              f'viewBox="0 0 {width} {height}" role="img" aria-labelledby="titre description" '
              'lang="fr" font-family="DejaVu Sans,Arial,sans-serif">',
              '<title id="titre">P5 · Coût et délai de détection par criticité</title>',
              '<desc id="description">Nombre de requêtes GET par minute et bornes de la médiane '
              'des délais de révocation, pour les seules paires exploitables du cluster kind sous WSL.</desc>',
              f'<rect width="{width}" height="{height}" fill="#f3f6f7"/>']
    def text(x,y,value,size=14,color=ink,weight=400,anchor="start"):
        pieces.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
                      f'font-weight="{weight}" fill="{color}">{escape(str(value))}</text>')
    def bar(x1,y,x2,color,thickness=1):
        pieces.append(f'<line x1="{x1:.2f}" x2="{x2:.2f}" y1="{y}" y2="{y}" '
                      f'stroke="{color}" stroke-width="{thickness}" stroke-linecap="round"/>')
    def tick(x, y, color):
        pieces.append(f'<path d="M {x:.2f} {y-5} v 10" stroke="{color}" stroke-width="1.5"/>')
    text(32,29,"P5    /    TRG     ·     KIND SOUS WSL",13,"#245b71",700)
    text(32,64,"Coût et délai de détection par criticité",28,ink,700)
    text(32,91,"Paires exploitables uniquement. Chaque bras suit quatre digests par classe.",15,faint)
    for i,(budget,b) in enumerate(panels):
        top = 108+i*358
        pieces.append(f'<rect x="22" y="{top}" width="1176" height="344" rx="12" fill="white" '
                      f'stroke="{line}"/>')
        text(45,top+34,f"Budget nominal de {budget} appels/min",19,ink,700)
        n=b["observed_pairs"]
        text(492,top+33,f"{n}/{b['planned_pairs']} paires",15,ink,600)
        if not n:
            text(46,top+82,"Aucune paire exploitable. Les débits et les délais restent indéterminés.",16,faint)
            continue
        detail="Débits comparables" if b["comparable_rates"] else "Coût égal non établi"
        discrepancy = ("Écart de " + _fmt(100*b["relative_gap"],2)+" %"
                       if b["relative_gap"] is not None else "Écart indéterminé")
        text(1174,top+33,discrepancy+"     ·     "+detail,14,faint,500,"end")
        for x,title in [(45,"Criticité"),(168,"Stratégie"),(345,"GET/min par classe"),
                        (635,"Part"),(725,"Délai médian en secondes")]:
            text(x,top+66,title,13,faint,700)
        for x,span,lim in [(345,193,cost_max),(725,265,lag_max)]:
            for fraction in (0,.5,1):
                value=lim*fraction
                label=_fmt(value, 0 if value.is_integer() else 2).rstrip("0").rstrip(",") if value%1 else str(int(value))
                text(x+fraction*span,top+87,label,11,faint,400,"middle")
        for j,(cls,name) in enumerate(CLASSES.items()):
            y0=top+98+j*80
            bar(45,y0,1174,line)
            text(45,y0+35,name,15,ink,650)
            text(45,y0+55,f"{4*n} cas/bras",12,faint)
            for k,strategy in enumerate(p5.STRATEGIES):
                row=b["classes"][cls][strategy]
                color=COLORS[strategy]
                y=y0+23+k*34
                text(168,y+5,strategy,14,color,600)
                bar(345,y,538,"#e8eff2",6)
                if row["source_cpm"] is not None and row["source_cpm"]>0:
                    bar(345,y,345+193*row["source_cpm"]/cost_max,color,7)
                text(605,y+5,_fmt(row["source_cpm"]),14,ink,500,"end")
                text(682,y+5,(_fmt(row["share"]*100)+" %" if row["share"] is not None else "—"),
                     13,faint,400,"end")
                median=row["latency_s"]["median"]
                lo,hi=median["bounds"]
                bar(725,y,990,"#e8eff2",2)
                def point(v):
                    return 725+265*v/lag_max
                ci=median["ci95"]
                if ci and ci[0] is not None:
                    left=point(ci[0])
                    right=point(ci[1]) if ci[1] is not None else 990
                    bar(left,y,right,color,1.8)
                    tick(left,y,color)
                    if ci[1] is not None:
                        tick(right,y,color)
                if lo is not None:
                    bar(point(lo),y,point(hi) if hi is not None else point(lo)+.1,color,9)
                text(1174,y+5,_range(median["bounds"]),14,ink,600,"end")
    y = 109+len(panels)*358
    text(33,y+16,"Le trait épais encadre la médiane. Le trait fin indique l’enveloppe bootstrap à 95 % à partir de dix paires.",13,ink)
    text(33,y+40,"La part correspond aux GET de la classe parmi tous les GET du bras. Les débits couvrent la fenêtre complète.",13,faint)
    text(33,y+64,"La borne ≥ signale une médiane sans limite supérieure estimable après censure. Les échelles sont communes aux budgets.",13,faint)
    pieces.append("</svg>")
    return "\n".join(pieces)
