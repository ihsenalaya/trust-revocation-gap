"""Figures vectorielles reproductibles, sans dépendance de rendu ni accès aux données."""
from __future__ import annotations

from html import escape
import math

W = 1360
INK, MUTED, GRID = "#122e45", "#486277", "#d9e3eb"
BLUE, GREEN, ORANGE, VIOLET = "#2261a7", "#007667", "#ae490d", "#7448a0"
PAPER, PALE = "#ffffff", "#f0f5f8"
FONT = "DejaVu Sans, Arial, sans-serif"


def fmt(x, decimals=3):
    return f"{x:.{decimals}f}".replace(".", ",").replace("-", "−")


def interval(bounds, decimals=3):
    if not bounds:
        return "—"
    a, b = [fmt(x, decimals) for x in bounds]
    return a if a == b else f"{a} à {b}"


def ticks(limit, count):
    if limit <= 0 or not math.isfinite(limit):
        return 1, 1
    base = 10 ** math.floor(math.log10(limit / count))
    step = next(s * base for s in (1, 2, 2.5, 5, 10) if s * base * count >= limit)
    return step, max(1, math.ceil(limit / step))


def plain(x):
    return f"{x:.5g}".replace(".", ",").replace("-", "−")


class Chart:
    def __init__(self, height, title, description):
        self.items = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" '
                      f'viewBox="0 0 {W} {height}" role="img" aria-labelledby="titre desc">',
                      f"<title id=\"titre\">{escape(title)}</title>",
                      f"<desc id=\"desc\">{escape(description)}</desc>"]
        self.rect(0, 0, W, height, PAPER)
        self.rect(0, 0, W, 6, GREEN)

    def text(self, x, y, value, size=16, color=INK, bold=False, anchor="start"):
        self.items.append(f'<text x="{x:.2f}" y="{y:.2f}" text-anchor="{anchor}" '
                          f'font-family="{FONT}" font-size="{size}" fill="{color}" '
                          f'font-weight="{"bold" if bold else "normal"}">{escape(str(value))}</text>')

    def line(self, x1, y1, x2, y2, color, width=1):
        self.items.append(f'<line x1="{x1:.2f}" y1="{y1:.2f}" x2="{x2:.2f}" y2="{y2:.2f}" '
                          f'stroke="{color}" stroke-width="{width}" stroke-linecap="round"/>')

    def rect(self, x, y, width, height, fill):
        self.items.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{width:.2f}" height="{height:.2f}" fill="{fill}"/>')

    def dot(self, x, y, radius, fill, stroke=PAPER):
        self.items.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{radius}" fill="{fill}" '
                          f'stroke="{stroke}" stroke-width="1.5"/>')

    def mark(self, x1, x2, y, color):
        if x2 - x1 > 8:
            self.line(x1, y, x2, y, color, 5)
            self.line(x1, y-6, x1, y+6, color, 2)
            self.line(x2, y-6, x2, y+6, color, 2)
        else:
            self.dot((x1+x2)/2, y, 5.2, color)

    def svg(self):
        return "\n".join(self.items + ["</svg>\n"])


def timeline(replay_dict):
    r = replay_dict
    t = r["timing_ns"]
    z = t["t0"]
    original = r["contrasts_ns"]
    glob = r["global_contrasts_ns"]
    scope = "PILOTE" if r["pilot"] else "SÉRIE PRINCIPALE"
    name = "P1  /  SUIVI LONG" if r.get("long") else "P1  /  P4"
    ident = f"{name}     •     {scope}     •     KIND SOUS WSL2"
    title = f"De la révocation à la dernière activité observée · {r['profile']}"

    def relative(bounds):
        if not bounds:
            return None
        return [(bounds[0] - z[1]) / 1e9, (bounds[1] - z[0]) / 1e9]

    def elapsed(key):
        return [v / 1e9 for v in glob[key]] if glob.get(key) else None

    phases = [("Changement signé", [0.0, 0.0], BLUE), ("Disponibilité observée", relative(t.get("availability")), BLUE),
              ("Lecture par le contrôleur", relative(t.get("controller_get")), BLUE),
              ("Décision", relative(t.get("decision")), BLUE)]
    actions = t.get("transport") or {}
    for key, label in (("patch", "PATCH du Deployment"), ("evict", "Requête d’éviction")):
        calls = actions.get(key, [])
        if not calls:
            phases.append((label, None, VIOLET))
        for i, req in enumerate(calls):
            suffix = f" {i+1}" if len(calls) > 1 else ""
            phases.append((f"{label}{suffix} · {req['code']}", relative([req["start_ns"], req["headers_ns"]]), VIOLET))
    phases.extend([
        ("REVOKED persisté", relative(t.get("t_state")), VIOLET),
        ("API · première absence", elapsed("api_first_minus_t0"), GREEN),
        ("API · confirmation", elapsed("api_confirmed_minus_t0"), GREEN),
        ("CRI · première absence", elapsed("cri_first_minus_t0"), GREEN),
        ("CRI · confirmation", elapsed("cri_confirmed_minus_t0"), GREEN),
        ("Linux · répliques initiales", [v/1e9 for v in original["linux_stop_minus_t0"]]
         if original.get("linux_stop_minus_t0") else None, ORANGE),
        ("Linux · toutes les instances", elapsed("linux_stop_minus_t0"), ORANGE)])
    x0, x1, y0, row_h = 355, 1070, 204, 39
    bottom = y0 + row_h*len(phases)
    chart = Chart(bottom + 156, title, f"{ident}. Intervalles observés depuis le changement signé. {r['attempt']}")
    chart.text(38, 40, ident, 15, GREEN, True)
    chart.text(W-38, 40, f"BLOC {r['block']}", 15, MUTED, True, "end")
    chart.text(38, 88, title, 30, INK, True)
    chart.text(38, 119, f"Essai {r['attempt']}", 16, MUTED)
    chart.text(38, 160, "ÉVÉNEMENT", 14, MUTED, True)
    chart.text((x0+x1)/2, 160, "SECONDES DEPUIS LE CHANGEMENT DE CONFIANCE", 14, MUTED, True, "middle")
    chart.text(W-38, 160, "BORNES EN SECONDES", 14, MUTED, True, "end")
    values = [x for _, bounds, _ in phases if bounds for x in bounds]
    right = max(1, max(values))
    step, nt = ticks(right, 8)
    minimum = min(0, min(values))
    minimum = min(minimum, -.05 * step)
    def x(v):
        return x0 + (x1 - x0) * (v - minimum) / (nt * step - minimum)
    for i in range(len(phases)):
        if i % 2:
            chart.rect(26, y0 + i * row_h, W-52, row_h, PALE)
    for i in range(nt + 1):
        tick = i * step
        chart.text(x(tick), y0-9, plain(tick), 14, MUTED, False, "middle")
        chart.line(x(tick), y0, x(tick), bottom, GRID if i else MUTED, 1.5 if i == 0 else 1)
    for i, (label, bounds, color) in enumerate(phases):
        y = y0 + (i+.5) * row_h
        chart.rect(38, y-8, 4, 16, color)
        chart.text(54, y+6, label, 16, INK, i == len(phases)-1)
        if bounds:
            chart.mark(x(bounds[0]), x(bounds[1]), y, color)
        chart.text(W-38, y+6, interval(bounds), 16, color if bounds else MUTED, True, "end")
    chart.line(26, bottom+4, W-26, bottom+4, GRID, 1.5)
    offsets = [c["offset_bounds_ns"] for c in r["observers"].get("clocks", []) if "worker" in c["host"]]
    clocks = "    ·    ".join(f"Nœud {i+1} {interval([v/1e6 for v in b])} ms" for i, b in enumerate(offsets))
    chart.text(38, bottom+38, "Décalages UTC estimés", 16, INK, True)
    chart.text(302, bottom+38, clocks if clocks else "Non disponibles", 16, MUTED)
    chart.text(38, bottom+68,
               f"Largeur de l’intervalle à la source {fmt((z[1]-z[0])/1e6)} ms    ·    "
               f"Suivi après confirmation {fmt(r.get('follow_s', 0))} s    ·    "
               f"Nouveaux UID observés {len(r['observers'].get('replacement_uids', []))}", 15, MUTED)
    chart.text(38, bottom+100, "Les segments donnent les bornes temporelles. Un point représente un intervalle trop court à cette échelle.", 15, MUTED)
    chart.text(38, bottom+127, "L’arrêt Linux est borné par sondage. Un tiret indique qu’une borne ne peut pas être établie.", 15, MUTED)
    return chart.svg()


def pairs(panel_dict):
    panel = panel_dict
    specs = []
    for base, label in (("t0", "Depuis le changement à la source"), ("state", "Depuis la persistance de REVOKED")):
        metrics = [("api_first", "API · première absence"), ("cri_first", "CRI · première absence"),
                   ("api_confirmed", "API · confirmation"), ("cri_confirmed", "CRI · confirmation"),
                   ("linux_initial", "Linux · répliques initiales"), ("linux_stop", "Linux · toutes les instances")]
        specs.append((label, [(name, panel["paired"].get(f"{key}_minus_{base}", {})) for key, name in metrics]))
    attempts = panel.get("shared", {}).get("attempts", [])
    scope = ("PILOTES" if attempts and all(a.startswith("pilot-") for a in attempts)
             else "SÉRIE PRINCIPALE" if attempts else "AUCUN BLOC EXPLOITABLE")
    title = "Différence de délai par bloc · grace0 moins sigterm"
    chart = Chart(990, title, "Effets appariés en secondes. Une valeur négative indique un délai plus court pour grace0.")
    chart.text(38, 40, f"P4     •     {scope}     •     KIND SOUS WSL2", 15, GREEN, True)
    chart.text(W-38, 40, f"BLOCS OBSERVÉS   {panel.get('n_blocks', 0)}", 15, MUTED, True, "end")
    chart.text(38, 88, title, 31, INK, True)
    chart.text(38, 123, "Chaque ligne regroupe les blocs où les deux profils ont donné une mesure exploitable.", 17, MUTED)
    metrics = [m for name, group in specs for _, m in group]
    values = [abs(v) for m in metrics for k in ("median_s", "ci95_s") for v in (m.get(k) or [])]
    step, nt = ticks(max(values, default=1), 4)
    start, zero, stop = 342, 581, 820
    def x(v):
        return zero + (stop-zero) * v / (nt * step)
    chart.text(38, 174, "MESURE", 14, MUTED, True)
    chart.text(305, 174, "N", 14, MUTED, True, "middle")
    chart.text(start, 174, "grace0 plus court", 15, GREEN, True)
    chart.text(stop, 174, "sigterm plus court", 15, ORANGE, True, "end")
    chart.text(1061, 174, "MÉDIANE (s)", 14, MUTED, True, "end")
    chart.text(W-38, 174, "IC À 95 % (s)", 14, MUTED, True, "end")
    for i in range(-nt, nt+1):
        chart.text(x(i*step), 201, plain(i*step), 14, MUTED, False, "middle")
    top = 215
    for name, group in specs:
        chart.rect(26, top, W-52, 35, PALE)
        chart.text(38, top+24, name, 16, INK, True)
        top += 35
        for i in range(-nt, nt+1):
            chart.line(x(i*step), top, x(i*step), top + 43*len(group), MUTED if i == 0 else GRID, 1.7 if i == 0 else 1)
        for label, m in group:
            y = top + 22
            md, ci = m.get("median_s"), m.get("ci95_s")
            color = MUTED if not md else GREEN if md[1] < 0 else ORANGE if md[0] > 0 else BLUE
            chart.text(38, y+6, label, 15, INK)
            chart.text(305, y+6, m.get("n", 0), 15, MUTED, False, "middle")
            if ci:
                a, b = map(x, ci)
                chart.line(a, y, b, y, MUTED, 2)
                for side in (a, b):
                    chart.line(side, y-5, side, y+5, MUTED, 1.4)
            if md:
                a, b = map(x, md)
                chart.line(a, y, b, y, color, 8)
                chart.dot((a+b)/2, y, 4.5, color)
            chart.text(1061, y+6, interval(md), 15, color, True, "end")
            chart.text(W-38, y+6, interval(ci), 15, MUTED, False, "end")
            top += 43
        top += 12
    chart.line(26, top, W-26, top, GRID, 1.5)
    chart.line(42, top+31, 84, top+31, BLUE, 8)
    chart.text(103, top+36, "Bornes de la médiane", 16, INK)
    chart.line(375, top+31, 420, top+31, MUTED, 2)
    chart.line(375, top+25, 375, top+37, MUTED, 1.5)
    chart.line(420, top+25, 420, top+37, MUTED, 1.5)
    chart.text(438, top+36, "Intervalle de confiance par rééchantillonnage des blocs", 16, INK)
    chart.text(38, top+72, "Le bleu indique une médiane dont les bornes incluent zéro. N compte les blocs appariés pour la mesure.", 15, MUTED)
    chart.text(38, top+99, "Un tiret indique une valeur non estimable. Les intervalles sont descriptifs et ne sont pas simultanés.", 15, MUTED)
    chart.text(38, top+126, "Les comparaisons portent sur deux profils qui diffèrent par la commande du PID 1 et par le délai de grâce.", 15, MUTED)
    return chart.svg()

