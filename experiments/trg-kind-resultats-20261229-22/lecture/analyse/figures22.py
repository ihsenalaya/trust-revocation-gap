"""Figures vectorielles hors ligne. Arguments synthese/ puis un répertoire neuf."""
from pathlib import Path
from html import escape
import json,csv,math,sys
D,OUT=map(Path,sys.argv[1:])
OUT.mkdir(exist_ok=False)
def rows(path):
    with (D/path).open(newline='',encoding='utf-8')as f:return list(csv.DictReader(f))
ink='#132e48'
soft='#536b80'
blue='#156580'
warm='#ac4211'
def fmt(x):return f'{x:.2f}'.replace('-','−').replace('.',',')
def label(x,y,s,size=16,c=ink,bold=400,anchor='start'):
    a.append(f'<text x="{x}" y="{y}" font-family="DejaVu Sans, sans-serif" font-size="{size}" fill="{c}" font-weight="{bold}" text-anchor="{anchor}">{escape(str(s))}</text>')
def line(x,y,z,t,c,w):
    a.append(f'<path d="M{x:.2f},{y:.2f} L{z:.2f},{t:.2f}" fill="none" stroke="{c}" stroke-width="{w}" stroke-linecap="round"/>')
def start(title,subtitle,H):
    a.clear()
    a.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{H}" viewBox="0 0 1000 {H}"><title>{escape(title)}</title><rect width="100%" height="100%" fill="white"/>')
    label(32,44,title,25,ink,700)
    label(32,74,subtitle,16,soft)
def save(file):
    (OUT/file).write_bytes(('\n'.join(a)+'\n</svg>\n').encode())
a=[]
def forest(title,subtitle,items,file):
    height=len(items)*58+202
    start(title,subtitle,height)
    lo=min(0,min(i[2]for i in items));hi=max(0,max(i[5]for i in items))
    step=max(1,math.ceil((hi-lo)/6))
    lo=min(-step,step*math.floor(lo/step));hi=max(step,step*math.ceil(hi/step))
    X=lambda v:306+(v-lo)*464/(hi-lo)
    for k in range(lo,hi+1,step):
        line(X(k),118,X(k),height-74,soft if k==0 else '#e2e8ef',1.8 if k==0 else 1)
        label(X(k),106,str(k).replace('-','−'),14,soft,400,'middle')
    label(790,106,'Bornes en secondes',15,soft)
    for i,(name,n,l,m1,m2,h) in enumerate(items):
        y=146+i*58
        c=blue if m2<0 else warm if m1>0 else soft
        label(32,y+6,name,17,ink,600)
        label(269,y+5,'n = '+str(n),15,soft,400,'end')
        line(X(l),y,X(h),y,c,2)
        for v in (l,h):line(X(v),y-6,X(v),y+6,c,2)
        line(X(m1),y,X(m2),y,c,11)
        label(790,y+6,fmt(m1)+' à '+fmt(m2),17,c,600)
    label(32,height-33,'Trait épais  ·  bornes de mesure                 Trait fin  ·  intervalle de confiance à 95 % par rééchantillonnage',15,soft)
    save(file)
t={r['metric']:r for r in rows('p14/signes.csv')if r['stratum']=='combined' and r['cohort']=='including_recovered' and r['family']=='api_cri'}
items=[]
for key,name in [('api_first','API · absence'),('api_confirmed','API · confirmation'),('cri_first','CRI · absence'),('cri_confirmed','CRI · confirmation')]:
    r=t[key+'_minus_t0'];lo,hi=json.loads(r['ci95_s'])
    items.append((name,r['n'],lo,*json.loads(r['median_s']),hi))
forest('P4    Écart apparié entre les profils depuis la publication','Médiane de grace0 − sigterm sur les blocs complets, reprises incluses. Une valeur négative favorise grace0.',items,'p4.svg')
items=[]
for r in rows('p5/rq4-effects.csv'):
    if r['stratum']=='cumulative' and r['scope']=='all':
        items.append((r['budget_cpm']+' · '+r['criticality'],r['pairs'],*[float(r[k])for k in ('latency_s_ci95_low','latency_s_low','latency_s_high','latency_s_ci95_high')]))
items.sort(key=lambda i:(i[0][:3],['High','Medium','Low'].index(i[0].split()[-1])))
forest('P5    Écart de latence par budget et par classe','Adaptive − Uniform en secondes. Paires principales, réglages natifs. Les intervalles sont descriptifs.',items,'p5.svg')
t={(int(r['size']),int(r['workers'])):r for r in rows('p3/rq5-cells.csv')if r['stratum']=='cumul' and r['selection']=='first'}
start('P3    Temps de convergence médian par vague','Premières tentatives exploitables. Chaque case donne les secondes puis le nombre de vagues retenues.',490)
label(32,114,'Artefacts',16,soft)
for j,k in enumerate([1,2,4,8]):
    x=166+j*201
    label(x+93,114,str(k)+' en parallèle',16,soft,500,'middle')
    for i,b in enumerate([10,20,40,80]):
        y=130+74*i
        r=t[b,k]
        if not j:label(44,y+40,str(b),22,ink,700)
        v=float(r['convergence_s_median'])
        alpha=min(1.,.04+v/38)
        c='white' if alpha>=.59 else ink
        a.append(f'<rect x="{x}" y="{y}" width="188" height="62" rx="5" fill="#004660" fill-opacity="{alpha:.3f}"/>')
        label(x+94,y+28,fmt(v)+' s',20,c,700,'middle')
        label(x+94,y+49,'n = '+r['convergence_s_n'],14,c,400,'middle')
label(32,459,'Les colonnes indiquent le nombre de réconciliations concurrentes. Les deux nœuds de travail partagent un hôte.',15,soft)
save('p3.svg')
