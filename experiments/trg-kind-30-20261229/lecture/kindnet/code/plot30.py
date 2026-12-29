"""Représentation sans interpolation des deux bornes empiriques de la survie."""
from html import escape
def render(curves,limits):
    out=['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1060 620" width="1060" height="620" role="img" aria-labelledby="titre exp">',
        '<title id="titre">Fin Linux opérationnelle sur les 90 essais courts historiques</title>',
        '<desc id="exp">Chaque panneau conserve trente essais. Le ruban indique les valeurs possibles de la survie empirique, censures incluses. Aucun intervalle de confiance.</desc>',
        '<rect width="1060" height="620" fill="#ffffff"/>',
        '<g font-family="DejaVu Sans, sans-serif" fill="#17283c">']
    def text(x,y,t,size=13,color='#17283c',anchor='start',weight='400'):
        out.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" fill="{color}" font-weight="{weight}">{escape(t)}</text>')
    text(32,38,'Fin Linux observée sur les essais courts',25,weight='700')
    text(32,64,'Fraction des essais dont la fin globale est postérieure à t. Le ruban conserve toutes les dates compatibles.',14)
    for i,(name,col) in enumerate([('default','#195288'),('grace0','#007968'),('sigterm','#9f491a')]):
        g=[x for x in curves if x['series']=='combined_short' and x['profile']==name and x['linux']=='global']
        left=61+340*i;top=150
        def x(t):return left+4.6*t
        def y(s):return top+282*(1-s)
        text(left,105,name,20,col,weight='700')
        count=next(v['censored'] for v in limits if v['series']=='combined_short' and v['profile']==name and v['linux']=='global')
        text(left,127,f"{g[0]['n']} essais · {count} censure"+('s' if count>1 else ''),13)
        for t in (0,10,20,30,40,50,60):
            out.append(f'<path d="M{x(t)} {top}v282" stroke="#e1e8ed"/>')
            text(x(t),455,str(t),12,anchor='middle')
        for s in (0,.25,.5,.75,1):
            out.append(f'<path d="M{left} {y(s)}h276" stroke="#cdd8df"/>')
            text(left-7,y(s)+4,str(int(s*100))+' %',11,anchor='end')
        def line(k):
            pts=[]
            for row in g:
                a,b=x(row['t_s']),y(row[k])
                if pts:pts.append((a,pts[-1][1]))
                pts.append((a,b))
            return pts
        lo=line('s_min');hi=line('s_max')
        fmt=lambda vs:' '.join(f'{a:.3f},{b:.3f}' for a,b in vs)
        out.append(f'<polygon fill="{col}" fill-opacity=".21" points="{fmt(lo+hi[::-1])}"/>')
        for edge in (lo,hi):out.append(f'<polyline points="{fmt(edge)}" stroke="{col}" stroke-width="2" fill="none"/>')
    text(530,484,'Temps depuis la publication de la révocation (s)',14,anchor='middle',weight='600')
    text(32,527,'Lecture',15,weight='700')
    text(32,550,'À 60 s, les 12 fins non confirmées sous sigterm autorisent encore une fraction de 0 à 40 %.',14)
    text(32,574,'Les observations s’arrêtent à des horizons différents. L’enveloppe concerne la fin retenue dans chaque fenêtre.',13)
    text(32,596,'Elle ne mesure ni les instructions CPU, ni une probabilité d’arrêt définitif, ni un intervalle de confiance.',13)
    return '\n'.join(out+['</g></svg>'])+'\n'
