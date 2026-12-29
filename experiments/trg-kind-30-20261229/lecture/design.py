"""Construction déterministe sans contact avec le cluster."""
import json,csv,random,hashlib,itertools,sys
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parent
def read(n):return json.loads((ROOT/n).read_bytes())
def make(dest):
 r=random.Random(20261229);rows=[];dest.mkdir(exist_ok=False)
 def add(lane,exp,ident,unit,**settings):
  rows.append(dict(id=ident,lane=lane,exp=exp,unit=unit,settings=settings))
 for row in read('kindnet/plan/plan.json'):add('kindnet','P14_'+row['serie'],row['id'],'trial',entry=row)
 for b in range(1,11):
  cells=list(itertools.product([10,20,40,80],[1,2,4,8]));r.shuffle(cells)
  for n,j in cells:add('kindnet','P3',f'v30-wave-{b:02}-{n}-{j}','wave',block=b,size=n,concurrency=j,first_node=1+(b%2),follow_s=60,cap_s=130)
 groups=[]
 for mode,budget in itertools.product(['native','controlled'],[120,180]):
  order=['PeriodicUniform','Adaptive']*15;r.shuffle(order)
  for k,o in enumerate(order,1):
   trace=[(c+'-'+str(i),r.randint(10000,42000 if mode=='native' else 150000))for c in ['high','medium','low']for i in range(1,5)]
   groups.append((mode,budget,k,o,trace))
 r.shuffle(groups)
 for mode,budget,k,o,trace in groups:
  uid=f'v30-pair-{mode}-{budget}-{k:02}'
  for a in [o,'Adaptive'if o=='PeriodicUniform'else 'PeriodicUniform']:
   tau=(1080 if a=='Adaptive'else 720)//budget if mode=='native'else (10 if budget==120 else 7)
   add('kindnet','P5_'+mode,uid+'-'+a,'arm',pair=uid,order=o,policy=a,cpm=budget,tau=tau,seconds=72 if mode=='native'else 180,events_ms=trace)
 for b in range(1,11):
  g=list(itertools.product(read('validite/images.json')['applications'].items(),[0,30]));r.shuffle(g)
  for (app,d),grace in g:add('kindnet','apps',f'v30-app-{b:02}-{app}-{grace}','trial',block=b,name=app,digest=d['manifest'],grace=grace,first_node=1+b%2)
 for a in csv.DictReader((ROOT/'p2/design/matrix.csv').read_text().splitlines()):add('p2','P2','v30-net-%03d'%int(a['trial']),'trial',entry=a)
 if len({r['id']for r in rows})!=len(rows):raise ValueError('doublon')
 with (dest/'plan.json').open('x')as f:json.dump(rows,f,ensure_ascii=False,separators=(',',':'))
 with (dest/'Missing.csv').open('x')as f:
  w=csv.writer(f,lineterminator='\n');w.writerow(['position','id','lane','series','unit','state','reason'])
  for i,t in enumerate(rows,1):
   w.writerow([i,t['id'],t['lane'],t['exp'],t['unit'],'not_started','storage+missing_target+qualification'if t['lane']=='kindnet'else 'storage+identity+qualification'])
 print(Counter(x['exp']for x in rows))
if __name__=='__main__':make(Path(sys.argv[1]))
