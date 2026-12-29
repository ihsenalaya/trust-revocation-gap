"""Vague 3.0, fenêtre après convergence. Aucun résultat imputé."""
NS=10**9
GAP=750_000_000
KINDS=('pods','assessments','deployments')
class Window:
 def __init__(self):
  self.origin=None;self.last={};self.seen=set();self.resets=0;self.closing={};self.coverage={}
 def observe(self,pods,ready,state,dep):
  rows=(pods,state,dep);fence=0;bad=False
  for k,r in zip(KINDS,rows,strict=True):
   if not r or r['name']!=k or r['status']!='OK' or r['code']!=200 or r['returncode']!=0 or not r.get('event_id'):raise ValueError('API')
   a,b=r['start']['mono_ns'],r['end']['mono_ns']
   if not(0<a<=b) or r['event_id']in self.seen:raise ValueError('chronologie ou doublon')
   self.seen.add(r['event_id'])
   if k in self.last:
    if a<self.last[k]or b<=self.last[k]:raise ValueError('ordre')
    bad|=b-self.last[k]>GAP
   self.last[k]=b;fence=max(b,fence)
  if pods['result'] or not ready or bad:
   if self.origin is not None:self.resets+=1
   self.origin=None;self.coverage={};self.closing={}
  if not ready or pods['result']:return False
  if self.origin is None:self.origin=fence
  self.coverage={k:r['start']['mono_ns']-self.origin for k,r in zip(KINDS,rows)}
  if min(self.coverage.values())>=60*NS:
   self.closing={r['name']:r['event_id']for r in rows}
  return bool(self.closing)
 def result(self,pods):
  return dict(origin_mono_ns=self.origin,closing_event=self.closing.get('pods'),final_pods=pods['event_id'],
     lower_ns=self.coverage.get('pods'),resets=self.resets,strict=len(self.closing)==3,
     last_lower_ns_by_stream=dict(self.coverage),last_event_by_stream=dict(self.closing),
     sensitivity_all_start_3s=len(self.coverage)==3 and min(self.coverage.values())>=3*NS)
def audit(rows,slots,track,compare=True):
 # Compare le cycle enregistré au cycle reconstruit. Les dernières lectures de nettoyage ne ferment rien.
 ts={s:track()for s in slots};win=Window();cycle={};out=None;observed=0
 for r in rows:
  k=r['name']
  if k in KINDS:
   if k in cycle:raise ValueError('doublon dans un cycle')
   cycle[k]=r
  elif k=='follow_cycle':
   if set(cycle)!=set(KINDS):raise ValueError('cycle incomplet')
   p,s,d=[cycle[j]for j in KINDS]
   if r['result']['pods']!=p['event_id']:raise ValueError('identité')
   if set(s['result'])!=set(ts) or set(d['result'])!=set(ts):raise ValueError('cohorte')
   present={a['slot']for a in p['result']}
   if present-set(ts):raise ValueError('Pod étranger')
   for j,v in ts.items():v.add(p,j in present)
   ready=all(t.confirmed for t in ts.values()) and all(x['state']=='REVOKED'and x['action']=='evict'for x in s['result'].values()) and all(x['desired']==0 and x['marker']=='true'for x in d['result'].values())
   win.observe(p,ready,s,d);out=win.result(p);observed+=1
   if compare and out!=r['result']['window']:raise ValueError('discordance')
   cycle={}
 if not observed or set(cycle)-{'deployments'}:raise ValueError('fin tronquée')
 return out
