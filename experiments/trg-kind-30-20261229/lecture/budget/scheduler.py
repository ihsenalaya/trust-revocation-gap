"""Variante contrôlée distincte. Un régulateur par bras partagé entre les 12 sujets.
Le transport authentifié et son journal d'incréments sont indépendants de ce module.
"""
import json,os,uuid,time,threading,hashlib
from pathlib import Path
NS=10**9
def require(t):
 if not t:raise ValueError('invariant de budget')
def wheel(strategy):
 require(strategy in ('PeriodicUniform','Adaptive'))
 mix='HML'*12 if strategy=='PeriodicUniform' else 'HMLHMHLMH'*4
 seen=dict(H=0,M=0,L=0);q=[]
 for c in mix:
  q.append(dict(H='high',M='medium',L='low')[c]+'-'+str(1+seen[c]%4));seen[c]+=1
 require(len(q)==36 and len(set(q))==12)
 return q
def max_gap(strategy):
 q=wheel(strategy)
 return {k:max((q+q).index(k,j+1)-j for j,t in enumerate(q)if k==t)for k in q}
class Bucket:
 """Interdiction des rafales même en cas de retard. Un créneau expiré est perdu."""
 def __init__(self,budget,strategy,t0,duration=180):
  require(budget in (120,180)and type(t0)is int and duration==180)
  self.b=budget;self.q=wheel(strategy);self.t0=t0;self.index=0;self.stop=duration*budget//60
  self.lock=threading.Lock();self.pid=os.getpid();self.last=None
 def slot(self,i):return self.t0+(60*NS*i+self.b-1)//self.b
 def grant(self,now):
  with self.lock:
   require(type(now)is int and os.getpid()==self.pid and (self.last is None or now>=self.last))
   if self.index==self.stop or now<self.slot(self.index):return None
   if self.last is not None and (now-self.last)*self.b<60*NS:return None
   i=(now-self.t0)*self.b//(60*NS)
   if i>=self.stop:return None
   self.index=i+1;self.last=now
   return i,self.q[i%36]
def run(budget,strategy,origin,request,dest,clock,admitted):
 """request(slot,request_id) doit renvoyer le reçu du transport source.
 On arrête au premier incident, même si le serveur a compté l'appel.
 """
 require(admitted(budget,strategy,origin))
 gate=Bucket(budget,strategy,origin);epoch=uuid.uuid4().hex;prev=None
 with Path(dest).open('x')as f:
  def persist(d):
   f.write(json.dumps(d,sort_keys=True)+'\n');f.flush();os.fsync(f.fileno())
  while gate.index<gate.stop:
   due=gate.slot(gate.index)
   if gate.last is not None:due=max(due,gate.last+(60*NS+gate.b-1)//gate.b)
   time.sleep(max(0,(due-time.monotonic_ns())/NS))
   before=clock();now=time.monotonic_ns()
   require(now<gate.slot(gate.stop))
   permit=gate.grant(now)
   if permit is None:continue
   i,k=permit;rid=uuid.uuid4().hex
   persist(dict(event='inflight',call=rid,process=epoch,slot=k,index=i,granted=now,stamp=before))
   try:
    r=request(k,rid)
    require(r['request_id']==rid and r['subject']==k and r['status']==200 and r['inflight_end']==0)
    require(r['increments']==1 and r['retry']==0 and r['process'] and not r['cache'])
    require(prev is None or (prev[0]==r['process']and prev[1]+1==r['counter']))
    prev=(r['process'],r['counter'])
    persist(dict(event='answer',call=rid,stamp=clock(),counter=prev[1],source=hashlib.sha256(prev[0].encode()).hexdigest()))
   except BaseException as e:
    persist(dict(event='failure',call=rid,kind=type(e).__name__));raise
  # L'arrêt du compteur est à la charge de l'observateur à t0 + 180 s.
  persist(dict(event='issued',expected=gate.stop,stamp=clock()))

