"""Chronologies en secondes depuis la décision du contrôleur. Aucune valeur 3.1."""
import csv,sys
from pathlib import Path
src=Path(__file__).parent
with (src/'relative_ns.csv').open()as f:rows=list(csv.DictReader(f))
rows.sort(key=lambda r:(r['placement'],int(r['trial'])))
def pos(t):return 150+float(t)*19.5
def q(r,k):return pos((int(r[k+'_lo_ns'])+int(r[k+'_hi_ns']))/2e9)
s=['<svg xmlns="http://www.w3.org/2000/svg" width="1160" height="1010" viewBox="0 0 1160 1010" font-family="sans-serif" fill="#192d3e">',
   '<rect width="1160" height="1010" fill="#fff"/>',
   '<text x="30" y="46" font-size="26" font-weight="bold">P2 historique · 30 quarantaines, temps depuis la décision TRG</text>',
   '<text x="30" y="79" font-size="17">Chaque ligne représente un essai 2.5. Les points indiquent le milieu des intervalles enregistrés.</text>']
series=[('last_ok','#007565','Dernière réponse réussie'),('compatible_drop','#bf3e21','Premier rejet compatible'),('fifth_attributed_drop','#5d4192','Cinquième rejet attribué'),('series_inputs_end','#3b5374','Preuves de la série réunies')]
for i,(_,col,legend)in enumerate(series):
    x=34+i*276
    s.append(f'<circle cx="{x}" cy="111" r="5" fill="{col}"/><text x="{x+14}" y="116" font-size="16">{legend}</text>')
for sec in range(0,51,5):
    x=pos(sec)
    s.append(f'<path d="M{x} 161v761" stroke="#e0e5ea"/><text x="{x}" y="151" font-size="14" text-anchor="middle">{sec} s</text>')
for i,r in enumerate(rows):
    y=180+25*i+int(i>=15)*9
    s.append(f'<text x="30" y="{y+5}" font-size="15">{r["placement"]} · {int(r["trial"]):02}</text>')
    s.append(f'<path d="M{pos(0)} {y} H{q(r,series[-1][0]):.1f}" stroke="#c6d1de" stroke-width="2"/>')
    for j,(k,col,_) in enumerate(series):
        s.append(f'<circle cx="{q(r,k):.1f}" cy="{y+[-3,3,0,0][j]}" r="4.3" fill="{col}"/>')
s.extend(['<text x="30" y="955" font-size="16">Rejet compatible et attribution indirecte sont deux jalons distincts. Aucune date de programmation du noyau.</text>',
          '<text x="30" y="982" font-size="15" fill="#475871">Source · export pseudonymisé 2.5, contre-audit 124b336, recalcul relative_ns.csv</text>','</svg>'])
data=('\n'.join(s)+'\n').encode()
p=src/'timeline.svg'
if sys.argv[1:]==['--init']:p.open('xb').write(data)
if p.read_bytes()!=data:raise ValueError('figure differs')
