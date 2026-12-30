"""ACR build overlay. The original acquisition and receipts stay untouched."""
from pathlib import Path

def unique(s,old,new):
    if s.count(old)!=1:
        raise ValueError("unexpected parent source: "+repr(old[:48]))
    return s.replace(old,new)

def wave(s):
    if s.count("d88p3")!=5 or s.count('f"p3-{rank:02d}"')!=2:
        raise ValueError("wave scope")
    s=s.replace("d88p3","d88p3fix").replace('f"p3-{rank:02d}"','f"pf-{rank:02d}"')
    s=unique(s,"import run as hc","import lease\nimport run as hc")
    s=unique(s,'"wave.py","evaluate.py","plan.py"', '"wave.py","evaluate.py","lease.py","plan.py"')
    s=unique(s,'def channel(self,n):','def channel(self,n,byname=None):')
    s=unique(s,'obj=self.api.req("configmaps",name)','obj=byname[name] if byname is not None else self.api.req("configmaps",name)')
    l=s.index("    def snapshot(self):")
    r=s.index("    def scale_up(self,n):")
    s=s[:l]+'''    def snapshot(self):
        return lease.snapshot(self)

'''+s[r:]
    s=unique(s,'''        self.snapshot()
        self.ctx_stop.set()
        self.renewal.join(10)
        need(not self.renewal.is_alive(),"renewal_active")''',
        '''        self.metrics()
        lease.prep(self)''')
    s=unique(s,"    def measure(self):","    def measure(self,out):")
    s=unique(s,'''                out["measurement_started"]=True
                self.measure()''','''                self.measure(out)''')
    l=s.index("                need(evaluate.ready(self.observe(")
    r=s.index("            except BaseException:",l)
    s=s[:l]+'''                self.profile_ready=evaluate.ready
                self.profile_trust=evaluate.state
                expiry=lease.fence(self)
                self.guard()
                need(expiry>time.time_ns()+lease.MIN_START+lease.CLOCK,"barrier_expiry")
                out["measurement_started"]=True
                self.event("barrier",stamp(),len(jobs))
                barrier.wait()
                lease.transition(self,"release")
'''+s[r:]
    s=unique(s,'variant="aks-native-mono-namespace-api-grace0"', '''variant="aks-p3fix-lease-v1-api-grace0",preparation_io_limit=6,
             require_lease_margin_ns=lease.MIN_START+lease.CLOCK''')
    # Preserve the explicit predecessor fix of the linked original.
    if 'if rank>1:paired(rank-1,prior_attempt,prior,rows,False)' not in s:
        raise ValueError("wrong predecessor")
    return s

def evaluator(s):
    s=unique(s,'from src import p5_source','from src import p5_source\nimport lease')
    s=unique(s,'f"p3-{doc','f"pf-{doc')
    s=unique(s,'    return dict(outcome=', '''    pre=lease.replay(rows,op,mark,doc,public)
    need(pre["valid_at_barrier"]==trust_at==size)
    pre["preparation_cpu_seconds"]=metric(metrics[1],cpu)-metric(metrics[0],cpu)
    metrics=metrics[1:]
    return dict(pre,outcome=''')
    return s

def main():
    for path,fn in [("wave.py",wave),("evaluate.py",evaluator),("dual.py",lambda s:unique(s,'"d88p3/"','"d88p3fix/"'))]:
        p=Path("/p5")/path
        new=fn(p.read_text())
        compile(new,path,"exec")
        p.write_text(new)

if __name__=="__main__":main()
