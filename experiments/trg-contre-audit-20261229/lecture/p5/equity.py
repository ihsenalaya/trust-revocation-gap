"""Relecture critique. Événements pour les distributions, paires pour l'inférence."""
import csv,math,random,sys
from statistics import mean,median
from pathlib import Path
src,dest=map(Path,sys.argv[1:])
dest.mkdir()
def read(f):return list(csv.DictReader(f.open()))
def write(name,data):
 with (dest/(name+'.csv')).open('x')as f:
  w=csv.DictWriter(f,fieldnames=data[0],lineterminator='\n')
  w.writeheader();w.writerows(data)
def check(t,*why):
 if not t: raise ValueError(why)
N=10**9
U,A='PeriodicUniform','Adaptive'
cls=('High','Medium','Low')
def key(x):return x['pair'],x['strategy'],x['slot']
e=src/'evidence'
pairs={x['pair']:x for x in read(e/'pairs.csv')}
raw={key(x):x for x in read(Path(__file__).with_name('series.csv'))}
slots=read(e/'slots.csv')
check(len(raw)==len(slots)==len(set(map(key,slots)))==1440 and len(pairs)==60)
per={}
for s in slots:
 k=key(s);p,a,t=k
 b=int(pairs[p]['budget_cpm'])
 r=raw[k]
 c=s['criticality']
 post,done,get,end,trusted,visible,finish=map(lambda x:int(r[x]),('post0','post1','first_read0','first_read1','last_trusted0','revoked1','finish'))
 check(0<=post<=done<=end<=visible and get<=end and trusted<=visible and finish>=72*N,k)
 intervals=[tuple(map(int,z.split(':')))for z in r['reads'].split()]
 check((get,end)in intervals and all(l<=h for l,h in intervals) and sorted(intervals)==intervals)
 api=(max(0,trusted-done)/N,(visible-post)/N)
 check(all(abs(x-float(s[w]))<1e-8 for x,w in zip(api,('low_s','high_s'))),'api',k,api,s)
 # Bornes de lecture côté serveur. Les trois intervalles ne sont pas additifs.
 read_v2=(max(0,get-done)/N,(end-post)/N)
 tail=(max(0,trusted-end)/N,(visible-get)/N)
 start=[l for l,h in intervals]
 gaps=[(j-i)/N for i,j in zip(start,start[1:]) if 0<=i<=j<72*N]
 tau=(720 if a==U else 1080)/b
 per[k]=dict(p=p,b=b,a=a,c=c,api=api,read=read_v2,tail=tail,gaps=gaps,tau=tau,
    retry=int(r['retry']),inc=int(r['increments']),nom=sum(0<=i<72*N for i in start),
    extra=sum(72*N<=i<finish for i in start),cross=sum(i<72*N<=j for i,j in intervals))
cost=[];tables=[]; effects=[];choices=[]
def q(x,l):return sorted(x)[math.ceil(l*len(x))-1]
def boot(x):
 rng=random.Random(20261229)
 n=len(x)
 a=[tuple(sum(t[i] for t in s)/n for i in range(2)) for s in (rng.choices(x,k=n)for _ in range(5000))]
 return dict(lo=mean(t[0]for t in x),hi=mean(t[1]for t in x),
  ci_low=q([z[0]for z in a],.025),ci_high=q([z[1]for z in a],.975),negative=sum(z[1]<0 for z in x),positive=sum(z[0]>0 for z in x))
for b in (120,180):
 pop=[p for p in pairs if int(pairs[p]['budget_cpm'])==b]
 check(len(pop)==30)
 for a in (U,A):
  for p in pop:
   d=[r for r in per.values()if r['p']==p and r['a']==a]
   check(len(d)==12 and len(set(t['inc'] for t in d))==1)
   nominal=sum(x['nom']for x in d)
   between=nominal+sum(x['extra']for x in d)
   check(all(v==int(pairs[p][('uniform'if a==U else 'adaptive')+'_'+name]) for v,name in [(nominal,'nominal_gets'),(between,'between_gets'),(d[0]['inc'],'increments')]))
   cost.append(dict(budget=b,pair=p,design=pairs[p]['design'],strategy=a,nominal=nominal,between=between,increments=d[0]['inc'],cross=sum(x['cross']for x in d),retry=max(x['retry']for x in d)))
  for c in cls:
   d=[r for r in per.values()if r['b']==b and r['a']==a and r['c']==c]
   check(len(d)==120)
   g=sum([x['gaps']for x in d],[])
   s=dict(budget=b,strategy=a,level=c,n=len(d),pairs=30,gets=sum(x['nom']for x in d),
    tau=d[0]['tau'],closed_gaps=len(g),over_tau=sum(x>d[0]['tau']for x in g),p95_gap=q(g,.95),maximum_gap=max(g),
    late5=sum(x['api'][0]>5 for x in d),maybe_late5=sum(x['api'][1]>5 for x in d),
    pairs_late5=len({x['p']for x in d if x['api'][0]>5}),pairs_maybe5=len({x['p']for x in d if x['api'][1]>5}),
    yes10=sum(x['api'][1]<=10 for x in d))
   for metric in ('api','read','tail'):
    for idx,l in enumerate(('lo','hi')):
     z=[x[metric][idx]for x in d]
     for quant in (.50,.90,.95,1):s[metric+'_'+l+str(int(quant*100))]=q(z,quant)
   tables.append(s)
 for endpoint in ('api','read','tail'):
  vectors={}
  for p in pop:
   def group(c,a):
    return [per[p,a,c.lower()+'-'+str(i)][endpoint]for i in range(1,5)]
   v=[]
   for c in cls:
    v.append(tuple(mean(x[i]for x in group(c,A))-mean(x[1-i]for x in group(c,U))for i in (0,1)))
   vectors[p]=v
   if endpoint=='api':
    choices.append(dict(budget=b,pair=p,id=pairs[p]['design'],first=pairs[p]['scheduled_first'],
      h_gain=v[0][1]<0,l_loss=v[2][0]>0,both=v[0][1]<0 and v[2][0]>0,
      low_late5=any(x[0]>5 for x in group('Low',A)),uniform_low_late5=any(x[0]>5 for x in group('Low',U))))
  for label,w in zip(('High','Medium','Low','equal','high_weight'),((1,0,0),(0,1,0),(0,0,1),(1,1,1),(6,3,1))):
   for sample in (('all','first_valid','U_first','A_first')if endpoint=='api' else ('all',)):
    valid=[p for p in pop if sample=='all' or (sample=='first_valid' and not any(r['retry']for r in cost if r['pair']==p)) or (sample in ('U_first','A_first')and pairs[p]['scheduled_first']==(U if sample=='U_first' else A))]
    x=[tuple(sum(wi*y[i]for wi,y in zip(w,vectors[p]))/sum(w) for i in (0,1))for p in valid]
    effects.append(dict(budget=b,metric=endpoint,utility=label,sample=sample,n=len(x),**boot(x)))
for r in read(src/'resultats/P5_effets.csv'):
 if r['mode']!='all':continue
 t,=[u for u in effects if u['metric']=='api' and u['budget']==int(r['budget'])and u['sample']=='all'and u['utility']==dict(H='High',M='Medium',L='Low').get(r['utility'],r['utility'])]
 check(all(abs(t[k]-float(r[j]))<1e-8 for k,j in zip(['lo','hi','ci_low','ci_high'],['mean_low','mean_high','ci_lower','ci_upper'])),'published',t,r)
write('paires',choices);write('cout',cost);write('distribution',tables);write('contrastes',effects)
print('P5',len(slots),'bornes API et 10 contrastes reproduits')

