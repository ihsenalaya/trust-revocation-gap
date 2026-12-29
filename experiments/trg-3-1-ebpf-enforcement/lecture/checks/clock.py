"""Diagnostic local, sans admission de cible. Une seule fenêtre, deux minutes."""
from time import monotonic_ns,time_ns,sleep
from pathlib import Path
import os,json,sys
def check(x):
 if not x:raise ValueError("truncated or invalid clock")
def qualify(lines):
 check(len(lines)==481)
 start=lines[0][0]
 check(all(a<=b and abs(a-start-i*250000000)<125000000 for i,(a,u,b) in enumerate(lines)))
 check(all(p[2]<q[0]for p,q in zip(lines,lines[1:])))
 check(lines[-1][2]-start>=120000000000)
 return max(u-a for a,u,b in lines)-min(u-b for a,u,b in lines)
if __name__=="__main__":
 dest=Path(sys.argv[1])
 if len(sys.argv)>2:
  with dest.open('x')as f:
   start=monotonic_ns()
   for i in range(481):
    if i:sleep(max(0,(start+i*250000000-monotonic_ns())/1e9))
    a=monotonic_ns();u=time_ns();b=monotonic_ns()
    if not i:start=a
    print(json.dumps([a,u,b]),file=f,flush=True)
   os.fsync(f.fileno())
 s=qualify([json.loads(l)for l in dest.read_text().splitlines()])
 print(json.dumps(dict(samples=481,span_ns=s,diagnostic=True)))
 sys.exit(0 if s<=5000000 else 75)
