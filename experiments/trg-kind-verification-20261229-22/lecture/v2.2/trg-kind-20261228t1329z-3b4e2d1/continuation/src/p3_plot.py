"""Standalone SVG for the P3 wave-level comparison. No filesystem access."""
from html import escape
import math

SIZES=(10,20,40,80)
WORKERS=(1,2,4,8)
COLORS=("#0066A6","#B55300","#087856","#7943A2")
SHAPES=("circle","square","diamond","triangle")
INK="#132F3F"
MUTED="#415C6B"
GRID="#DAE3E7"
SOFT="#F1F6F8"


def _number(x):
    if x is None:
        return None
    if isinstance(x,bool) or not isinstance(x,(int,float)) or not math.isfinite(x) or x<0:
        raise ValueError("P3 non-finite or negative observation")
    return float(x)


def _fmt(number,digits=2):
    return f"{number:.{digits}f}".rstrip("0").rstrip(".").replace(".",",")


def _count(x):
    if x is None:
        return "—"
    if type(x) is not int or x<0:
        raise ValueError("bad P3 wave count")
    return str(x)


def _ceil(x):
    if x<=0:
        return 5
    scale=10**math.floor(math.log10(x/5))
    return next(v*scale for v in (1,1.5,2,2.5,3,4,5,6,8,10) if v*scale>=x/5)


def _value(cell,rate):
    if cell is None:
        return None,None
    if rate:
        d=cell["by_horizon"]["10"]
        y,ci=d["observed_proportion"],d.get("wave_bootstrap_ci95")
        n=d["valid_waves"]
    else:
        d=cell["metrics"]["convergence_s"]
        y,ci=d["median"],d.get("median_ci95")
        n=d["n"]
    _count(n)
    y=_number(y)
    if n==0:
        if y is not None:
            raise ValueError("unobserved value with zero denominator")
        return None,None
    if y is None:
        return None,None
    if ci is not None:
        if len(ci)!=2 or any(v is None for v in ci):
            raise ValueError("incomplete interval")
        ci=tuple(_number(v) for v in ci)
        if ci[0]>ci[1]:
            raise ValueError("unordered interval")
    if rate and max([y]+list(ci or ()))>1:
        raise ValueError("proportion exceeds one")
    return y,ci


def svg(analysis):
    """Render the dictionary returned by src.p3_analysis.analyze in memory."""
    stage=analysis["stage"]
    if stage not in ("pilot","main") or analysis.get("experiment","P3")!="P3":
        raise ValueError("expected separate P3 pilot or main data")
    cells={}
    for c in analysis["cells"]:
        key=(c["size"],c["workers"])
        if key in cells or key[0] not in SIZES or key[1] not in WORKERS:
            raise ValueError("unexpected P3 cell")
        cells[key]=c
    label="PILOTES" if stage=="pilot" else "SÉRIE PRINCIPALE"
    out=['<svg xmlns="http://www.w3.org/2000/svg" width="1440" height="1110" '
         'viewBox="0 0 1440 1110" role="img" aria-labelledby="titre explication">',
         '<title id="titre">P3 · Révocations simultanées sur deux nœuds kind</title>',
         '<desc id="explication">À gauche, durée médiane des vagues entièrement vérifiées. '
         'À droite, proportion d’artefacts confirmés en dix secondes. Les cellules sans mesure '
         'interrompent les courbes. Le tableau précise les effectifs par taille et par '
         'concurrence du contrôleur.</desc>',
         '<rect width="1440" height="1110" fill="#ffffff"/>',
         '<g font-family="Segoe UI, DejaVu Sans, Arial, sans-serif" '
         'style="font-variant-numeric:tabular-nums">']
    put=out.append
    def text(x,y,value,size=17,weight=400,color=INK,anchor="start"):
        put(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" '
            f'font-weight="{weight}" fill="{color}">{escape(str(value))}</text>')
    def line(x1,y1,x2,y2,color=GRID,thickness=1):
        put(f'<line x1="{x1:.2f}" x2="{x2:.2f}" y1="{y1:.2f}" y2="{y2:.2f}" '
            f'stroke="{color}" stroke-width="{thickness}"/>')
    def marker(pos,x,y,r=6):
        color,shape=COLORS[pos],SHAPES[pos]
        style=f'fill="{color}" stroke="#fff" stroke-width="1.4"'
        if shape=="circle":
            put(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="{r}" {style}/>')
        elif shape=="square":
            put(f'<rect x="{x-r:.2f}" y="{y-r:.2f}" width="{2*r}" height="{2*r}" {style}/>')
        else:
            corners=([(x,y-r-1),(x+r+1,y),(x,y+r+1),(x-r-1,y)] if shape=="diamond"
                     else [(x,y-r-2),(x+r+1,y+r),(x-r-1,y+r)])
            points=" ".join(f"{a:.2f},{b:.2f}" for a,b in corners)
            put(f'<polygon points="{points}" {style}/>')
    text(60,47,f"P3    /    {label}    /    KIND SOUS WSL2",16,700,"#00675C")
    text(60,98,"Révocations simultanées",40,700)
    text(60,134,"Deux nœuds kind sur un même hôte. Un digest distinct par Deployment, avec une réplique et un délai de grâce nul.",18,400,MUTED)
    text(60,185,"Concurrence du contrôleur",18,600)
    for i,w in enumerate(WORKERS):
        x=405+i*231
        line(x-22,179,x+22,179,COLORS[i],3)
        marker(i,x,179)
        text(x+34,185,f"{w} worker"+("s" if w>1 else ""),17,600,COLORS[i])
    line(60,210,1380,210,GRID,1.3)

    def panel(rate):
        x0=757 if rate else 60
        left=x0+77
        right=x0+606
        bottom,top=565,333
        series="rate" if rate else "convergence"
        headline="Confirmations à 10 s" if rate else "Temps de convergence"
        subtitle=("Part des artefacts confirmés depuis leur propre révocation"
                  if rate else "Médiane des vagues entièrement vérifiées, en secondes")
        text(x0,254,headline,25,700)
        text(x0,285,subtitle,16,400,MUTED)
        values={(n,w):_value(cells.get((n,w)),rate) for n in SIZES for w in WORKERS}
        maxima=[max([v]+list(ci or ())) for v,ci in values.values() if v is not None]
        step=.2 if rate else _ceil(max(maxima,default=5))
        ymax=5*step
        def yy(v):
            return bottom-(bottom-top)*v/ymax
        def xx(i):
            return left+43+i*(right-left-86)/3
        for i in range(6):
            value=i*step
            y=yy(value)
            line(left,y,right,y,GRID if i else "#8296A0",1.3)
            tick=(f"{round(100*value)} %" if rate else _fmt(value,3))
            text(left-12,round(y+6,2),tick,15,400,MUTED,"end")
        for i,n in enumerate(SIZES):
            text(round(xx(i),2),595,n,17,600,INK,"middle")
        text(round((left+right)/2),627,"Artefacts par vague",16,400,MUTED,"middle")
        if not maxima:
            text(round((left+right)/2),464,"Aucune mesure exploitable",18,600,MUTED,"middle")
        points=[]
        for j,w in enumerate(WORKERS):
            previous=None
            for i,n in enumerate(SIZES):
                result,ci=values[n,w]
                if result is None:
                    previous=None
                    continue
                x,y=xx(i)+(j-1.5)*15,yy(result)
                if previous is not None:
                    a,b,prior=previous
                    put(f'<path class="segment" data-metric="{series}" data-workers="{w}" '
                        f'data-from="{prior}" data-to="{n}" d="M {a:.2f} {b:.2f} L {x:.2f} {y:.2f}" '
                        f'fill="none" stroke="{COLORS[j]}" stroke-width="2.6" stroke-linecap="round"/>')
                points.append((j,w,n,x,y,result,ci))
                previous=(x,y,n)
        for j,w,n,x,y,result,ci in points:
            def fmt(v):
                return (_fmt(100*v,2)+" %" if rate else _fmt(v,3)+" s")
            label=f"{n} artefacts · {w} worker"+("s" if w>1 else "")+" · "+fmt(result)
            if ci:
                label+=f" · IC à 95 % de {fmt(ci[0])} à {fmt(ci[1])}"
            put(f'<g class="point" data-metric="{series}" data-size="{n}" data-workers="{w}">'
                f'<title>{escape(label)}</title>')
            if ci is not None:
                low,high=yy(ci[0]),yy(ci[1])
                line(x,high,x,low,COLORS[j],1.7)
                for end in (low,high):
                    line(x-4,end,x+4,end,COLORS[j],1.7)
            marker(j,x,y)
            put("</g>")

    panel(False)
    panel(True)
    line(720,236,720,628,GRID)
    line(60,657,1380,657,GRID,1.3)
    text(60,701,"Effectifs par cellule",24,700)
    text(60,734,"Chaque case donne les vagues convergées / exploitables / lancées / prévues. Le tiret indique un effectif indisponible.",17,400,MUTED)
    text(84,779,"Contrôleur",16,600,MUTED)
    centers=[437,704,971,1235]
    for x,n in zip(centers,SIZES):
        text(x,779,f"{n} artefacts",16,600,MUTED,"middle")
    for j,w in enumerate(WORKERS):
        y=815+43*j
        if not j%2:
            put(f'<rect x="60" y="{y-27}" width="1320" height="43" fill="{SOFT}"/>')
        marker(j,95,y-5)
        text(121,y,f"{w} worker"+("s" if w>1 else ""),17,600,COLORS[j])
        for x,n in zip(centers,SIZES):
            cell=cells.get((n,w))
            if cell:
                vals=(cell["metrics"]["convergence_s"]["n"],cell["valid"],cell["launched"],cell.get("planned"))
                value=" / ".join(_count(v) for v in vals)
                if vals[0]>vals[1] or vals[1]>vals[2] or (vals[3] is not None and vals[2]>vals[3]):
                    raise ValueError("inconsistent P3 denominators")
                text(x,y,value,17,600 if vals[0]!=vals[2] else 400,INK,"middle")
            else:
                text(x,y,"—",17,400,MUTED,"middle")
    line(60,973,1380,973,GRID)
    text(60,1009,"Les barres indiquent les IC à 95 % par rééchantillonnage de vagues entières, à partir de cinq vagues exploitables.",16,400,MUTED)
    text(60,1040,"Seule la première tentative de chaque essai entre dans les courbes. Une valeur manquante interrompt le tracé.",16,400,MUTED)
    text(60,1071,"La confirmation associe l’état REVOKED, la réduction à zéro et l’absence stable des Pods dans l’API Kubernetes.",16,400,MUTED)
    put("</g></svg>")
    return "\n".join(out)+"\n"
