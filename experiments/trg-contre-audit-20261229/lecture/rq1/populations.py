"""Sensibilité de position et de population. Aucun appel réseau."""
from datetime import datetime,timezone
from pathlib import Path
from statistics import median
import csv,sys
src,dest=map(Path,sys.argv[1:])
def load(k):return list(csv.DictReader((src/'rq1'/'historique'/(k+'.csv')).open()))
def date(s):
 if not s:return None
 d=datetime.fromisoformat(s)
 return d.astimezone(timezone.utc)if d.tzinfo else d.replace(tzinfo=timezone.utc)
def month(d):return d.strftime('%Y-%m')if d else ''
rows=load('timestamps')
assert len(rows)==len(set(x['cve']for x in rows))==300
times=[{k:date(x[k])for k in ('ghsa','osv','nvd')}for x in rows]
records=[]
def stat(metric,subset,x,pop=''):
 if not x:return
 r=dict(metric=metric,subset=subset,n=len(x),negative=sum(i<0 for i in x),tied=sum(i==0 for i in x),positive=sum(i>0 for i in x),
        median_s=median(x),population=pop,min_median_s='',max_median_s='')
 if pop:
  k=pop-len(x)
  assert len(x)>pop/2
  r.update(min_median_s=median(x+[-float('inf')]*k),max_median_s=median(x+[float('inf')]*k))
 records.append(r)
rekor=load('rekor')
assert len(set(x['index']for x in rekor))==len(rekor)==1000
stat('integration_cert','available',[int(r['integrated_time'])-date(r['cert_not_before']).timestamp() for r in rekor if r['cert_not_before']],1000)
for k in ('nvd','ghsa'):
 both=[x for x in times if x[k] and x['osv']]
 tri=[x for x in both if all(x.values())]
 def calc(group,subset,n=''):stat(k+'_osv',subset,[(x[k]-x['osv']).total_seconds() for x in group],n)
 calc(both,'available',300)
 calc(tri,'common')
 calc([x for x in both if not all(x.values())],'not_common')
 calc([x for x in tri if month(x['ghsa'])!='2022-05'],'common_without_may')
 calc([x for x in tri if month(x['ghsa'])=='2022-05'],'common_may')
 calc([x for x in both if month(x['osv'])!='2022-05'],'without_osv_may')
 for title,f in [('before',lambda t:t<'2022-05'),('may',lambda t:t=='2022-05'),('after',lambda t:t>'2022-05')]:
  calc([x for x in both if f(month(x['osv']))],'osv_'+title)
 for m in sorted(set(month(x[k])for x in both)):
  calc([x for x in both if month(x[k])!=m],'omit_'+m)
assert [r['median_s']for r in records if r['subset']=='available']==[18,1056.1965,86422]
with dest.open('x')as f:
 w=csv.DictWriter(f,fieldnames=records[0],lineterminator='\n');w.writeheader();w.writerows(records)
print(len(records),'résumés sur dates archivées')
