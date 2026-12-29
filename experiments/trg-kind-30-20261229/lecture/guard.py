"""Barrière négative. Aucun droit de création ou de collecte."""
import os,time,hashlib,sys,datetime,re,shutil,json,fcntl
from pathlib import Path
LIMIT=5000000
def check(b):
 if not b:raise ValueError('preuve absente, altérée ou contradictoire')
def capacity():
 return dict(host=shutil.disk_usage('/mnt/c').free//2**20,mem=int(re.search(r'MemAvailable:\s+([0-9]+)',Path('/proc/meminfo').read_text())[1])//1024,results=shutil.disk_usage('.').free//2**20)
def room():
 m=capacity();check(m['host']>=1200 and m['mem']>=2000 and m['results']>=4096)
def check_clock(rows,pre=True):
 check(len(rows)==481 if pre else len(rows)>=2)
 low=[];high=[];prev=None
 for i,r in enumerate(rows):
  a,u,b=r
  check(all(type(x)is int for x in r) and 0<a<=b)
  if prev is not None:
   check(a>prev)
   if pre:check(abs(a-rows[0][0]-i*250000000)<125000000)
  prev=b;low.append(u-b);high.append(u-a)
 if pre:check(rows[-1][2]-rows[0][0]>=120000000000)
 span=max(high)-min(low)
 return dict(accepted=span<=LIMIT,span_ns=span)
def gate(receipt,version,expected):
 check(version=='3.0-kind'and receipt['contract']==expected and receipt['version']==version)
 check(receipt['identity_verified'] is True and receipt['matched']==receipt['total']>0)
 for k in ('backup','exclusive','locks','no_pressure','clock_domain','instrument_qualified','approval'):
  check(receipt[k] is True)
 check(receipt['open']==0 and receipt['admitted']is True)
def sample():return [time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]
def prequalify(dest,revalidate):
 # revalidate est imposé par le futur pilote privé sous ses verrous.
 room();revalidate()
 with dest.open('x')as f:
  fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
  def write(d):
   f.write(json.dumps(d)+'\n');f.flush();os.fsync(f.fileno())
  q=[]
  for i in range(481):
   if i:
    due=q[0][0]+250000000*i
    time.sleep(max(0,(due-time.monotonic_ns())/1e9))
   q.append(sample());write(q[-1])
   if i%20==0:room()
  revalidate()
  v=check_clock(q);write(v)
  return 0 if v['accepted']else 75
if __name__=='__main__':
 m=capacity();print(json.dumps(m))
 # Le reçu 2.5 ne peut jamais servir d'admission 3.0.
 print('Admission fermée. Cible 3.0 non qualifiée.')
 sys.exit(75)

