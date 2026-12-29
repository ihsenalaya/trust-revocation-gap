"""Vérification complémentaire de la roue 3.0. Ne certifie ni réseau ni validité du transport."""
import hashlib
def require(t,k):
 if not t: raise ValueError(k)
def validate(events,source,order,origin,budget,before,after,source_epoch):
 require(budget in (120,180) and len(order)==36 and len(set(order))==12 and bool(source_epoch),'configuration')
 n=budget*3
 require(len(events)==2*n+1 and events[-1]['event']=='issued' and events[-1]['expected']==n,'journal court')
 require(len(source)==n and after-before==n and before>=0,'incréments')
 seen=set();process=events[0]['process'];last=None
 for i in range(n):
  a,b=events[2*i:2*i+2]; s=source[i]
  require(a['event']=='inflight' and b['event']=='answer' and a['index']==i,'trou')
  require(a['process']==process and process and b['source']==hashlib.sha256(source_epoch.encode()).hexdigest() and s['process']==source_epoch,'source')
  require(a['call']==b['call']==s['request_id'] and a['call'] and a['call'] not in seen,'identifiant')
  seen.add(a['call'])
  require(a['slot']==s['subject']==order[i%36] and b['counter']==s['counter']==before+i+1,'ordre')
  require(s['increments']==1 and s['status']==200 and s['inflight_end']==s['retry']==0 and s['cache']is False,'incident')
  t=a['granted']
  require(type(t)is int and (t-origin)*budget//60000000000==i and (last is None or (t-last)*budget>=60000000000),'cadence')
  last=t
 return n
