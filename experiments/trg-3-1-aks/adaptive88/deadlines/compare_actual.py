"""Comparaison descriptive des six bras vérifiés. Aucune valeur imputée."""
import csv
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
CLASSES = ("High", "Medium", "Low")
ARMS = ("A88B-1", "A88B-4", "A88C-4")
STIMULI = {120: "p5v3-120-29", 180: "p5v3-180-06"}
NS = 10**9


def check(ok, what):
    if not ok:
        raise ValueError(what)


def number(row, field):
    check(re.fullmatch(r"[0-9]+", row[field]), field)
    return int(row[field])


def fr(value, places):
    return f"{value:.{places}f}".replace(".", ",")


def median(row):
    lo, hi = (row["median_detected_" + end + "_ns"] for end in ("lo", "hi"))
    if not number(row, "detected"):
        check(not lo and not hi, "médiane sans détection")
        return "—"
    a, b = Decimal(lo), Decimal(hi)
    check(0 <= a <= b <= 72 * NS, "bornes médianes")
    floor = (a / NS).quantize(Decimal("0.001"), rounding=ROUND_FLOOR)
    ceil = (b / NS).quantize(Decimal("0.001"), rounding=ROUND_CEILING)
    return f"[{fr(floor, 3)} – {fr(ceil, 3)}]"


def read(path, block, arms):
    rows = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        r = csv.DictReader(stream, strict=True)
        check(r.fieldnames and len(set(r.fieldnames)) == len(r.fieldnames), "en-tête")
        for row in r:
            key = row["arm"], row["priority"]
            check(None not in row and None not in row.values() and row["block"] == block
                  and key not in rows, f"{block} ligne ou doublon")
            rows[key] = row
    check(set(rows) == {(a, p) for a in arms for p in CLASSES}, f"{block} bras ou classe")
    return rows


def load_block(folder, budget, arms):
    block = f"s{budget}"
    main = read(folder / f"{block}.csv", block, arms)
    gaps = read(folder / f"{block}-gaps.csv", block, arms)
    tau = {120: 9, 180: 6}[budget]
    expected_order = list(arms) if budget == 120 else list(reversed(arms))
    prefix = "a88c" if arms == ARMS[2:] else "a88s"
    for arm in arms:
        h = main[arm, "High"]
        d = gaps[arm, "High"]
        check(re.fullmatch(f"{prefix}-{block}-(?!00)[0-9]{{2}}-{arm.lower()}", h["uid"]), "unité")
        check(all(re.fullmatch("[0-9a-f]{64}", h[k + "_sha256"])
                  for k in ("archive", "arm_result", "deployment")), "empreinte")
        n = lambda k: number(h, k)
        check(n("workers") == int(arm[-1]) and n("clock_span_ns") <= 5_000_000, "horloge ou concurrence")
        check(n("cap_spacing_ns") == (60 * NS + budget - 1) // budget <= n("min_grant_spacing_ns"),
              "espacement")
        check(n("source_get") == n("arrivals_72s") ==
              sum(number(main[arm, p], "source_get_class") for p in CLASSES), "GET source")
        check(number(d, "expected_404") + number(d, "other_errors") == n("kubernetes_error")
              and max(n("kubernetes_error"), n("kubernetes_get")) <= n("kubernetes_total"), "API")
        check(Decimal(h["cpu_s"]).is_finite() and Decimal(h["cpu_s"]) >= 0
              and min(n("rss_start_bytes"), n("rss_end_bytes")) > 0, "ressources")
        for p in CLASSES:
            r, g = main[arm, p], gaps[arm, p]
            q = lambda k: number(r, k)
            check(r["uid"] == h["uid"] and r["stimulus"] == STIMULI[budget]
                  and q("order") == expected_order.index(arm) + 1 and q("delay_ns") == NS
                  and q("budget") == budget and q("tau_s") == tau, "conditions")
            check(q("withdrawals") == 4 == q("detected") + q("censored")
                  == q("by10") + q("after10") + q("unknown10")
                  and q("by10") <= q("detected"), "dénominateur")
            median(r)
            check(g["raw_sha256"] == h["archive_sha256"] and q("gaps") == number(g, "n_gaps")
                  and q("over_tau") == number(g, "n_late") <= q("gaps")
                  and q("right_missing") == number(g, "gaps_unclosed"), "rapprochement des intervalles")
            if q("gaps"):
                check((q("longest_gap_ns") > tau * NS) == bool(q("over_tau")), "maximum et τ")
            else:
                check(not r["longest_gap_ns"], "maximum sans intervalle")
    return main, gaps


def report(home=HERE):
    detail, cost, findings = [], [], []
    archives = set()
    for b in STIMULI:
        m, g = load_block(home.parent / "saturation", b, ARMS[:2])
        c, cg = load_block(home, b, ARMS[2:])
        m.update(c)
        g.update(cg)
        for arm in ARMS:
            h, d = m[arm, "High"], g[arm, "High"]
            check(h["archive_sha256"] not in archives, "archive réutilisée")
            archives.add(h["archive_sha256"])
            cpu = fr(Decimal(h["cpu_s"]), 3)
            rss = [fr(number(h, f"rss_{t}_bytes") / 2**20, 2) for t in ("start", "end")]
            cost.append(f"| {b} | {arm} | {h['source_get']} | {number(h, 'peak_arrivals_60s')} | "
                        f"{number(h, 'between_get')} / {number(h, 'counter_delta')} | "
                        f"{h['kubernetes_get']} / {h['kubernetes_total']} | {d['expected_404']} / "
                        f"{d['other_errors']} | {cpu} | {rss[0]} → {rss[1]} |")
            for p in CLASSES:
                r = m[arm, p]
                peak = fr(Decimal(r["longest_gap_ns"]) / NS, 9) if r["longest_gap_ns"] else "—"
                detail.append(f"| {b} | {arm} | {p} | {r['tau_s']} | {peak} | {r['over_tau']}/{r['gaps']} | "
                              f"{r['right_missing']} | {r['source_get_class']} | {r['detected']}/4 | "
                              f"{r['by10']} / {r['after10']} / {r['unknown10']} | {median(r)} |")
        old, new = (m[arm, "Low"] for arm in ARMS[1:])
        moves = ", ".join(f"{p} {number(m[ARMS[2], p], 'source_get_class') - number(m[ARMS[1], p], 'source_get_class'):+d}"
                          for p in CLASSES)
        residual = [f"{p} {c[ARMS[2], p]['over_tau']}/{c[ARMS[2], p]['gaps']}" for p in CLASSES
                    if number(c[ARMS[2], p], "over_tau")]
        findings.append(f"- **{b} GET/min**. À quatre réconciliations, Low dépasse τ sur "
                        f"{old['over_tau']}/{old['gaps']} intervalles sous B et "
                        f"{new['over_tau']}/{new['gaps']} sous C. Variation des GET source de C par rapport à B "
                        f"({moves}). Dépassements observés sous C ({', '.join(residual) or 'aucun sur les intervalles fermés'}).")
    return "\n".join([
        "## AKS · Adaptive88 sous surcharge", "",
        "Une fenêtre de 72 s par bras et par budget, avec 1 s de délai ajouté à chaque GET source. "
        "B-1 et B-4 utilisent un et quatre traitements concurrents. C-4 change le calendrier à concurrence inchangée. "
        "Les trois bras rejouent les mêmes douze retraits par budget, quatre par priorité.", "",
        *findings, "",
        f"La fraîcheur ne résume pas le délai de détection. À {b} GET/min, la médiane Low passe de {median(old)} s avec B-4 à {median(new)} s avec C-4. Le coût et le maximum des appels sur 60 s sont indiqués séparément.", "",
        "| GET/min | Bras | Priorité | τ (s) | Intervalle max (s) | > τ / fermés | Non clos | GET source | Détectés | ≤ 10 s / après / incertains | Médiane détectés (s) |",
        "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---|", *detail, "",
        "Le maximum du tableau concerne l’espacement des lectures. Les [72 délais individuels et leurs maxima par groupe de quatre](maxima.csv) sont bornés séparément. Avec C-4, le maximum de détection est inférieur à celui de B-4 pour les trois classes à 120 GET/min et supérieur pour les trois classes à 180 GET/min, même en tenant compte des bornes temporelles. Ces écarts concernent uniquement ces exécutions. Recalcul privé par `python3 -I -B maxima.py B120.json C120.json B180.json C180.json` sur les sorties des lecteurs review.py. "
        "Les bornes médianes représentent l’incertitude de mesure parmi les détections. Les retraits non détectés restent censurés.", "",
        "| GET/min | Bras | GET source 72 s | Pic sur 60 s | Entre relevés / incréments | API GET / appels | 404 attendues / autres erreurs | CPU (s) | RSS début → fin (Mio) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|", *cost, "",
        "Les compteurs et les GET peuvent franchir des bornes différentes. Les 404 attendues concernent le sélecteur de panne. "
        "Le CPU mesure le processus et la RSS deux instantanés. Les bras B et C ont été exécutés séparément. "
        "Un unique passage par condition ne démontre ni équivalence des coûts, ni supériorité générale, ni absence de famine. "
        "Ces contrôles restent hors des 88 essais AKS et des 420 essais historiques kind.", "",
        "Sources vérifiées en amont, avec leurs tableaux d’intervalles associés " +
        " · ".join(f"[{v} s{b}]({path}s{b}.csv) [intervalles]({path}s{b}-gaps.csv)"
                   for v, path in (("B", "../saturation/"), ("C", "./")) for b in STIMULI) + "."
    ])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    try:
        print(report())
    except (OSError, ValueError, KeyError, TypeError, csv.Error, InvalidOperation) as exc:
        reason = Path(exc.filename).name if isinstance(exc, OSError) and exc.filename else str(exc)
        sys.exit(f"Comparaison refusée, fichier absent ou incohérent ({reason}).")
