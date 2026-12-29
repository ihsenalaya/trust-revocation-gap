from pathlib import Path
import csv,sys,html
R=Path(__file__).resolve().parent
def table(p):return list(csv.DictReader((R/p).read_text().splitlines()))
def text(x,y,s,size=16,color='#183147',weight=400):
 return f'<text x="{x}" y="{y}" font-family="DejaVu Sans,sans-serif" font-size="{size}" fill="{color}" font-weight="{weight}">{html.escape(s)}</text>'
def line(x,y,x1,y1,color,w):
 return f'<line x1="{x:.2f}" x2="{x1:.2f}" y1="{y:.2f}" y2="{y1:.2f}" stroke="{color}" stroke-width="{w}" stroke-linecap="round"/>'
def main(dest):
 dest.mkdir()
 def save(name,h,content):
  (dest/name).write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="1040" height="{h}" viewBox="0 0 1040 {h}"><rect width="100%" height="100%" fill="#f8fafc"/>'+''.join(content)+'</svg>\n')
 v=[text(36,47,'P2    Quand dispose-t-on de la preuve réseau ?',26,weight=700),text(36,79,'30 quarantaines historiques  •  Médianes des bornes depuis la publication (s)',17)]
 a={x['metric']:x for x in table('p2/history/timing.csv')if x['population']=='all'and x['ref']=='t0'}
 x=lambda s:360+11.5*s
 for i in range(0,41,10):
  v.extend([line(x(i),112,x(i),393,'#d7e3ed',1),text(x(i)-4,106,str(i),12)])
 for i,(k,t)in enumerate([('creation','Création API'),('first_imported','Premier import observé'),('compatible_drop','Premier rejet compatible'),('first_http_failure','Première expiration HTTP'),('attributed_drop','Premier rejet attribué'),('fifth_attributed_http','Cinquième échec attribué'),('brackets_end','Fin du second relevé')]):
  r=a[k];l,h=[float(r['median_'+b+'_s'])for b in ['lo','hi']];y=137+39*i;c='#057b76' if i>3 else '#285283'
  v.extend([text(36,y+5,t),line(x(0),y,x(l),y,'#bdd0de',4),line(x(l),y,x(h),y,c,10),text(855,y+5,f'{l:.3f} – {h:.3f}',15,c,600)])
 v.append(text(36,427,'Les intervalles ne datent pas la bascule du datapath. Chaque ligne a sa propre médiane.',15))
 save('p2.svg',453,v)
 v=[text(36,47,'P5    Quel effet selon la classe et la priorité ?',26,weight=700),text(36,79,'180 GET/min  •  30 paires historiques  •  Adaptive moins Uniform, en secondes',17)]
 a={r['utility']:r for r in table('resultats/P5_effets.csv')if r['budget']=='180'and r['mode']=='all'}
 x=lambda s:595+242*s
 for i in [-1,0,1]:
  v.extend([line(x(i),115,x(i),375,'#a9bccb'if i else '#29394a',1.5),text(x(i)-5,107,str(i),13)])
 for i,(k,t)in enumerate([('H','High'),('M','Medium'),('L','Low'),('equal','Poids égaux'),('high_weight','Poids 60 / 30 / 10')]):
  g=a[k];lo,hi,l,h=[float(g[b]) for b in ('mean_low','mean_high','ci_lower','ci_upper')];y=141+i*52;c='#047a71'if h<0 else '#ae5020'if l>0 else '#53677b'
  v.extend([text(36,y+5,t,17,weight=600),line(x(l),y,x(h),y,c,2),line(x(lo),y,x(hi),y,c,12),line(x(l),y-6,x(l),y+6,c,2),line(x(h),y-6,x(h),y+6,c,2)])
 v.extend([text(36,408,'Trait épais  •  bornes de mesure de la moyenne     Trait fin  •  enveloppe bootstrap à 95 %',16),text(36,438,'Une différence négative indique une détection plus rapide sous Adaptive avec ses réglages natifs.',15)])
 save('p5.svg',465,v)
if __name__=='__main__':main(Path(sys.argv[1]))
