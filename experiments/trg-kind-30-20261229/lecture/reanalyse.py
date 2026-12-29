"""Réestimation historique exploratoire. Les unités sont les blocs et paires."""
import sys,math,random,itertools,json,csv
from pathlib import Path
from statistics import median as med
from collections import Counter
ROOT=Path(__file__).resolve().parent
def read(n):return list(csv.DictReader((ROOT/'evidence'/n).read_text().splitlines()))
def check(x):
 if not x:raise ValueError('invariant statistique')
def save(p,rows):
 with p.open('x',newline='')as f:
  w=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n');w.writeheader();w.writerows(rows)
def sign(a,b):
 n=a+b
 return min(1.,sum(math.comb(n,i)for i in range(min(a,b)+1))*2/(2**n))
def holm(rows,k='raw',out='holm'):
 m=0.
 for i,r in enumerate(sorted(rows,key=lambda r:r[k])):
  m=max(m,min(1.,(len(rows)-i)*r[k]));r[out]=m
def ci(v):
 if not v:return (None,None)
 rng=random.Random(20261229);b=sorted(med(rng.choices(v,k=len(v)))for i in range(5000))
 return b[124],b[4874]
def waves(out):
 allw=read('waves.csv')
 d={(int(r['size']),int(r['workers']),int(r['block'])):r for r in allw}
 check(len(d)==len(allw)==160 and all(r['status']=='ok'for r in allw))
 check(sum(r['first']=='True'and r['follow_all_3s']=='True'for r in allw)==129)
 tables=[];diffs=[];inter=[];cost=[]
 for mode in ('first','slots','strict'):
  def usable(r):return mode=='slots' or r['first']=='True' and (mode!='strict'or r['follow_all_3s']=='True')
  def val(r,k):return float(r[k]) if k=='convergence_s'else int(r[k])/int(r['size'])
  def diff(n,i,j,k):
   a={}
   for block in range(1,11):
    x,y=d[n,i,block],d[n,j,block]
    if x['version']==y['version']and usable(x) and usable(y):a[block]=val(y,k)-val(x,k)
   return a
  size_rows=[]
  for n in (10,20,40,80):
   for j in (1,2,4,8):
    group=[r for (size,w,b),r in d.items()if size==n and w==j and usable(r)]
    for h in (5,10,20,30,60):
     v=[sum(int(r[k+str(h)])for r in group)for k in 'ec'];u=n*(10-len(group))
     tables.append(dict(mode=mode,size=n,concurrency=j,horizon_s=h,waves=len(group),occurrences=n*len(group),unknown_or_excluded=u,first=v[0],final=v[1],whole=sum(int(r['c'+str(h)])==n for r in group),lower=v[1]/(10*n),upper=(v[1]+u)/(10*n)))
    for k in ('convergence_s','first_read_median_s','controller_cpu_s','controller_rss_MiB','queue_mean_s','work_mean_s','throughput'):
     v=sorted([n/float(r['convergence_s'])if k=='throughput'else float(r[k])for r in group if k=='throughput'or r[k]])
     cost.append(dict(mode=mode,size=n,concurrency=j,metric=k,n=len(v),median=med(v)if v else '',q10=v[int(.1*(len(v)-1))]if v else '',q90=v[math.ceil(.9*(len(v)-1))]if v else ''))
   family=[]
   for i,j in [(1,2),(2,4),(4,8),(1,8)]:
    for k in ['convergence_s','c5','c10','c30','c60']:
     g=diff(n,i,j,k);v=list(g.values());neg=sum(x<0 for x in v);pos=sum(x>0 for x in v)
     a,b=ci(v);u=10-len(g)
     r=dict(mode=mode,size=n,start=i,end=j,metric=k,n=len(g),blocks=' '.join(map(str,g)),median=med(v) if v else '',ci_low=a,ci_high=b,neg=neg,pos=pos,ties=len(v)-neg-pos,raw=sign(neg,pos),adverse=max(sign(neg+t,pos+u-t)for t in range(u+1)),holm15='',holm60='',holm2='')
     if j!=8 or i!=1:family.append(r)
     diffs.append(r)
   holm(family,out='holm15');size_rows+=family
  holm(size_rows,out='holm60')
  holm([r for r in diffs if r['mode']==mode and r['size']==80 and r['start']==1 and r['end']==8 and r['metric']in ('convergence_s','c10')],out='holm2')
  for k in ['convergence_s','c10']:
   x,y=diff(10,1,8,k),diff(80,1,8,k)
   ids=[b for b in sorted(x.keys()&y.keys()) if d[10,1,b]['version']==d[80,1,b]['version']]
   v=[y[b]-x[b]for b in ids];a,b=ci(v)
   inter.append(dict(mode=mode,metric=k,interaction='(8-1)_80 minus (8-1)_10',n=len(v),blocks=' '.join(map(str,ids)),median=med(v) if v else '',ci_low=a,ci_high=b))
 for f,r in [('P3_horizons',tables),('P3_blocs',diffs),('P3_interactions',inter),('P3_ressources',cost)]:save(out/(f+'.csv'),r)
def p5(out):
 rows=read('slots.csv');pairs=read('pairs.csv');check(len(pairs)==len({p['pair']for p in pairs})==60 and len(rows)==1440)
 check(sum(x['disjoint']=='True'for x in rows)==7)
 effects=[];bypair=[];cost=[]
 for budget in ('120','180'):
  pp=[p for p in pairs if p['budget_cpm']==budget];check(len(pp)==30)
  for q in ['nominal','between']:
   u,a=[sum(int(p[t+'_'+q+'_gets'])for p in pp)for t in ['uniform','adaptive']]
   ok=sum(int(p[t+'_'+q+'_gets'])==int(p[t+'_increments'])for t in ['uniform','adaptive']for p in pp)
   rate=[sum(int(p[t+'_'+q+'_gets'])for p in pp)/sum(int(p[t+'_'+q+'_duration_ns'])for p in pp)*60e9 for t in ['uniform','adaptive']]
   gap=2*abs(rate[1]-rate[0])/sum(rate)
   cost.append(dict(budget=budget,window=q,uniform=u,adaptive=a,agree=ok,arms=60,relative_gap=gap,nominal_pass=q=='nominal' and ok==60 and gap<=.02))
  for setting in ['all','common_clock']:
   per=[]
   for p in pp:
    q=[r for r in rows if r['pair']==p['pair']]
    check(len(q)==len(set((v['strategy'],v['slot'])for v in q))==24)
    vals=[]
    for c in ('High','Medium','Low'):
     effects_c=[]
     for j in range(1,5):
      key=c.lower()+'-'+str(j)
      u,a=[next(v for v in q if v['criticality']==c and v['slot']==key and v['strategy']==s)for s in ('PeriodicUniform','Adaptive')]
      if setting!='all'and 'True'in (u['disjoint'],a['disjoint']):continue
      lo=float(a['low_s'])-float(u['high_s']);hi=float(a['high_s'])-float(u['low_s'])
      check(lo<=hi);effects_c.append((lo,hi))
     check(0<len(effects_c)<=4)
     v=[sum(t[i] for t in effects_c)/len(effects_c)for i in (0,1)]
     bypair.append(dict(budget=budget,mode=setting,pair=p['pair'],criticality=c,n=len(effects_c),low=v[0],high=v[1]))
     vals.append(v)
    per.append(vals)
   for label,weights in [('H',(1,0,0)),('M',(0,1,0)),('L',(0,0,1)),('equal',(1,1,1)),('high_weight',(6,3,1))]:
    v=[tuple(sum(w*z[i]for w,z in zip(weights,r))/sum(weights)for i in [0,1])for r in per]
    rng=random.Random(20261229)
    def avg(v,i):return sum(r[i]for r in v)/len(v)
    b=[rng.choices(v,k=len(v))for _ in range(5000)]
    lo,hi=[sorted(avg(t,i)for t in b)[rank]for i,rank in [(0,124),(1,4874)]]
    effects.append(dict(budget=budget,mode=setting,utility=label,n=len(v),mean_low=avg(v,0),mean_high=avg(v,1),ci_lower=lo,ci_upper=hi,certain_faster=sum(x[1]<0 for x in v),certain_slower=sum(x[0]>0 for x in v)))
 for f,r in [('P5_cout',cost),('P5_effets',effects),('P5_paires',bypair)]:save(out/(f+'.csv'),r)
def main(dest):
 dest.mkdir(exist_ok=False)
 waves(dest);p5(dest)
if __name__=='__main__':main(Path(sys.argv[1]))
