"""Recalculate the A renewal window from byte-identical verified captures."""
from pathlib import Path
import argparse, sys, json, types
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
import launch10 as a
from launch10 import prep, need, m, sha, one

p=m.q
read=p.read

def check(n,d,prior,previous,targets):
    c,i,j,t=a.validate(d)
    need(n==10 and previous[0]==a.SRC08 and prior==d.parent/(a.C08+'-run') and
         targets==t['prior_pods'] and t['prior_record_sha256']==sha(j['journal']['data']['record'].encode()),
         'ancestor')
    need(read(d/'log-start/retry.json')==t and read(d/'log-start/precheck.json')==j and
         all((d/k).read_bytes()==v for k,v in a.bound(d).items()),'startup evidence')
    for pr in j['probes']:
        hold=read(d/'log-start'/('hold-'+pr['ns']+'.json'))
        need(pr['ns']==hold['ns'] and pr['uid']==hold['uid'] and pr['rv']!=hold['rv'],'quiescent redirect')
    return c,i,j

def reader(pin,proof):
    body=prep.pinned(HERE.parent/'read_pending'/'replay.py','6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b')
    body=one(body[body.index('def reader('):body.index('def inspect(')],'    # Only the body',
             '''    replace("p['duration_s']==80", "p['duration_s']==192")
    # Only the body''')
    env=dict(p.__dict__)
    exec(compile(body,'renewal_120_c10','exec'),env)
    x=env['reader'](10,pin,proof)
    x.traces=[]
    old=x.transport
    def track(plan,logs,rows,*args):
        x.traces.extend(rows)
        return old(plan,logs,rows,*args)
    x.transport=track
    return x

def verify(d,copies,prefix):
    need(prefix[0]==prefix[1]==sha((d/'prefix.json').read_bytes()),'prefix copies')
    ra=d/'reassembled'
    prior=d.parent/(a.C08+'-run')
    h=sha((ra/'capture.tgz').read_bytes())
    need(h==copies[0]==copies[1] and h!=a.SRC08,'new copies')
    pin=sha((ra/'capture'/'SHA256SUMS').read_bytes())
    checksum,cap=p.archive(d,pin)
    need(checksum==h,'checksum')
    old=(a.SRC08,prior/'reassembled'/'capture')
    targets=read(d/'retry.json')['prior_pods']
    for name,value in [('status.json','log-start'),('agent-created.jsonl','log-start'),('driver.json','log-drive')]:
        need((d/value/name).read_bytes()==(cap/name).read_bytes(),'activation')
    inherited=prep.pinned(HERE.parent/'resume08'/'replay08.py','75fa87b793e3f94cce4a30d8968f5f5410a09ee6feaf67295cce040e502216c4')
    inherited=inherited[inherited.index('def bind_start('):inherited.index('def replay(')]
    env=dict(p=p,need=need,read=read,sha=sha,config=types.SimpleNamespace(make=a.make,RUN=a.m.OLD))
    exec(compile(inherited.replace('198','234'),'c10_first_grant','exec'),env)
    env['bind_start'](d,cap)
    env['transport'](d,h,pin)
    f=types.FunctionType(p.prefix_check.__code__,dict(p.prefix_check.__globals__,check_boundary=check))
    proof=f(10,d,cap,prior,old,targets)
    need(proof['initial_generation']==233 and proof['final_generation']>234,'journal')
    x=reader(pin,proof)
    x.cap_root=cap
    res=x.examine(d,cap,None,pin)
    need(res['agent']['object_sha256']==p.OBJECT05 and
         res['timing']['revocation_generation']==proof['final_generation'],'kernel commit or journal')
    commits=list(p.old.read_commits(cap/'controller.jsonl'))
    diag=m.continuation_code()
    plan=read(cap/'plan.json')
    origin=plan['start_ns']
    res['agent']['renewal2']=diag['correlate'](diag['read_traces'](x.signed_events),x.signed_events,
                                           commits,origin,origin+res['timing']['T0_since_origin_ns'])
    res['renewal120']=replay.summarize(x,x.traces,commits,plan,res)
    res['renewal120']['variant']='renewal120-a01'
    res.update(verified_archive=True,selected_worker=0,archive_sha256=h)
    need(p.archive(d,pin)==(h,cap),'capture changed')
    return res

if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('directory',type=Path)
    args.add_argument('--copies',nargs=2,required=True)
    args.add_argument('--prefix',nargs=2,required=True)
    o=args.parse_args()
    print(json.dumps(verify(o.directory,o.copies,o.prefix),allow_nan=False,sort_keys=True))
