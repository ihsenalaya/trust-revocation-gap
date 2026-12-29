"""Analyses exploratoires et figures. Aucun accès aux cibles."""
import json,sys,csv,math,random
from statistics import median
from pathlib import Path
src=Path(__file__).parent
ref,dest=map(Path,sys.argv[1:]);dest.mkdir()
def rows(f):return list(csv.DictReader(f.open()))
def write(name,data):
 with (dest/name).open('x')as f:
  w=csv.DictWriter(f,fieldnames=data[0],lineterminator='\n')
  w.writeheader();w.writerows(data)
p2=rows(src/'p2/results/exposure_s.csv')
groups={k:[r for r in p2 if int(r['block'])==k]for k in range(1,11)}
assert len(p2)==len({r['trial']for r in p2})==30 and all(len(g)==3 for g in groups.values())
def summary(data,key,end):
 return median(float(r[key+'_'+end])for r in data)
rng=random.Random(20261229)
samples=[sum(rng.choices(list(groups.values()),k=10),[])for _ in range(5000)]
out=[]
for k in ('last_start_from_api','last_ok_from_api','compatible_drop_from_api','attribution_gap','first_return_from_withdrawal'):
 out.append(dict(metric=k,units=30,blocks=10,lo=summary(p2,k,'lo'),hi=summary(p2,k,'hi'),
    bootstrap025=sorted(summary(s,k,'lo') for s in samples)[124],bootstrap975=sorted(summary(s,k,'hi') for s in samples)[4874]))
write('p2_bootstrap.csv',out)
# Vérifier le périmètre des corrections de multiplicité au lieu de choisir la plus petite.
allrows=rows(ref/'resultats/P3_blocs.csv')
families=[]
def check_holm(data,column,n):
 assert len(data)==n
 mx=0.
 for j,r in enumerate(sorted(data,key=lambda d:float(d['raw']))):
  a,b=int(r['neg']),int(r['pos'])
  v=min(1.,sum(math.comb(a+b,i)for i in range(min(a,b)+1))*2/2**(a+b))
  assert v==float(r['raw'])
  mx=max(mx,min(1.,(n-j)*v))
  assert mx==float(r[column])
for mode in ('first','strict','slots'):
 d=[r for r in allrows if r['mode']==mode]
 adj=[r for r in d if int(r['end'])==2*int(r['start'])]
 check_holm(adj,'holm60',60)
 for z in ('10','20','40','80'):check_holm([r for r in adj if r['size']==z],'holm15',15)
 main=[r for r in d if (r['size'],r['start'],r['end'])==('80','1','8')and r['metric']in ('convergence_s','c10')]
 check_holm(main,'holm2',2)
 families+=main+[r for r in adj if r['size']=='40'and r['metric']=='convergence_s'and r['start']=='2']
write('p3_sensibilite.csv',families)
def begin(title,desc,height):
 return [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 {height}" font-family="DejaVu Sans,sans-serif"><title>{title}</title><desc>{desc}</desc><rect width="100%" height="100%" fill="#faf9f5"/>',text(32,42,title,23,1),text(32,73,desc,14)]
def text(x,y,t,z=14,b=0,c='#193745',align='start'):
 return f'<text x="{x}" y="{y}" text-anchor="{align}" font-size="{z}" font-weight="{700 if b else 400}" fill="{c}">{t}</text>'
def line(x,y,end,v,c='#d9dfdf',w=1):
 return f'<path d="M{x},{y} L{end},{v}" stroke="{c}" stroke-width="{w}" stroke-linecap="round"/>'
def save(doc,f):(dest/f).write_text('\n'.join(doc+['</svg>'])+'\n')
h=begin('Après la création, la cible répond encore','30 quarantaines, classées par dernière réponse réussie. Temps en secondes depuis la création API.',785)
def X(x):return round(146+x*20,3)
for i in range(0,36,5):h.extend([line(X(i),110,X(i),707),text(X(i),101,i,13,1,align='middle')])
for j,r in enumerate(sorted(p2,key=lambda x:float(x['last_ok_from_api_lo']))):
 y=121+20*j;t=X(float(r['last_ok_from_api_lo']));u=X(float(r['compatible_drop_from_api_hi']))
 h.extend([text(32,y+4,f"#{int(r['trial']):02d}   {r['placement']}",13),line(X(0),y,t,y,'#b9d8d2',6),
 line(t,y,u,y,'#193745',2),f'<circle cx="{t}" cy="{y}" r="3.5" fill="#006956"/>',line(u,y-5,u,y+5,'#b64118',2)])
h+=[text(32,741,'● Dernière réponse, borne basse',14,1,'#006956'),text(364,741,'┃ Premier rejet compatible, borne haute',14,1,'#b64118'),text(32,766,'Le segment clair situe le délai écoulé. Il ne garantit pas une disponibilité continue.',13)]
save(h,'p2.svg')
h=begin('À 180 GET/min, le gain dépend de la classe','Adaptive moins Uniform, détection API en secondes. Trente paires par ligne, quatre changements par classe.',455)
def X(x):return round(507+235*x,3)
for i in (-1,-.5,0,.5,1,1.5):h+=[line(X(i),120,X(i),364,'#647786'if i==0 else '#d9dfdf',1.5),text(X(i),108,str(i).replace('.',','),14,1,align='middle')]
effects=rows(src/'p5/out/contrastes.csv')
for j,r in enumerate(t for t in effects if t['metric']=='api' and t['sample']=='all'and t['budget']=='180'):
 y=145+j*47
 h+=[text(32,y+5,dict(equal='Poids égaux',high_weight='60 / 30 / 10').get(r['utility'],r['utility']),16,1),
 line(X(float(r['ci_low'])),y,X(float(r['ci_high'])),y,'#546c7c',2),line(X(float(r['lo'])),y,X(float(r['hi'])),y,'#006956'if j==0 else '#b64118'if j==2 else '#526589',11)]
h+=[text(32,397,'Trait épais  ·  bornes de mesure de la différence moyenne',14,1),text(32,425,'Trait fin  ·  enveloppe bootstrap à 95 % par paires. Valeurs négatives en faveur d’Adaptive.',14)]
save(h,'p5.svg')
print('Bootstrap par blocs, familles de tests et deux figures reproduits')
