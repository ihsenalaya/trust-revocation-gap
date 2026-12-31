"""Direct arm counts and bounded within-pair differences, NeuVector minus TRG32."""
import csv, io, sys, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bilan as b

def interval(a, t, v, k, label):
    fields = [k+s for s in ('_lo_ns','_hi_ns')]
    x,y=[tuple(r[f] for f in fields) for r in (t,v)]
    delta = (None,None)
    if all(x+y):
        b.require(int(x[0])<=int(x[1]) and int(y[0])<=int(y[1]),'interval')
        delta=int(y[0])-int(x[1]),int(y[1])-int(x[0])
    for name,p in (('trg',x),('nv',y),('delta',delta)):
        a[name+'_'+label+'_lo_ns'],a[name+'_'+label+'_hi_ns']=p

def row(n, phase, f, pair):
    t,v=[pair[k] for k in b.ARMS]
    for key in ('control_digest','http_digest','placement','stimulus','pool_sha256','script_sha256'):
        b.require(t[key] and t[key]==v[key],key)
    d=f.with_name(f.stem+'-delays.csv')
    raw=d.read_bytes()
    b.require(not d.is_symlink() and (d.parent/(d.name+'.sha256')).read_text().split()==
              [hashlib.sha256(raw).hexdigest(),d.name], 'delay hash')
    act='withdraw' if t['stimulus']=='quarantine' else 'none'
    details=[item for item in csv.DictReader(raw.decode().splitlines()) if item['action']==act]
    b.require(len(details)==2 and set(x['arm'] for x in details)==set(pair),'delay arms')
    times={q['arm']:q for q in details}
    a=dict(rank=n,edition=phase,placement=t['placement'],signal=t['stimulus'],
           first=t['arm'] if t['order']=='1' else v['arm'],proof=f.parent.name+'/'+f.name)
    for k,r in [('trg',t),('nv',v)]:
        b.require(times[r['arm']]['raw_sha256']==r['raw_sha256'],'crosslink')
        for field in ('verdict','raw_sha256','target_during_ok','target_during_n','post_decision_ok',
                      'post_decision_n','returns_after_confirmation','restored','target_after_ok','target_after_n',
                      'total_cpu_ns','adapter_cpu_ns','peak_sum_rss_bytes','filter_observations','attribution'):
            a[k+'_'+field]=r[field]
        for role in ('target_health','witness','witness_health'):
            for tag in ('ok','n'):
                a[k+'_'+role+'_'+tag]=sum(int(r[role+'_'+phase+'_'+tag]) for phase in ('before','during','after'))
    for field in ('total_cpu_ns','peak_sum_rss_bytes','post_decision_ok','target_after_ok','target_health_ok'):
        x,y=a['trg_'+field],a['nv_'+field]
        a['delta_'+field]=int(y)-int(x) if x!='' and y!='' else None
    for field in ('last_ok','stable_start','confirmed','recovery'):
        interval(a,t,v,field,field)
    for field in ('detection_from_signal','decision_from_detection','decision_from_signal','decision_to_command','command_to_confirmation','confirmation_from_signal'):
        interval(a,times[t['arm']],times[v['arm']],field,field)
    for field in ('snapshot1_ns','snapshot2_ns','snapshot3_ns','nv_lookup_ns','patch_request_ns','nv_readback_ns','nv_action_cpu_ns'):
        a['bridge_'+field]=times[v['arm']][field]
    return a

def table(final):
    rows=[row(n,*p) for n,p in b.collect(final).items()]
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(rows[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode('ascii')

if __name__=='__main__':
    b.require(sys.argv[1:] in (['--write'],['--check']),'usage')
    payload=table(True)
    csvfile=b.HERE/'paired.csv'
    h=hashlib.sha256(payload).hexdigest()
    for path,body in ((csvfile,payload),(csvfile.with_suffix('.csv.sha256'),(h+'  paired.csv\n').encode())):
        if sys.argv[1]=='--write' and not path.exists():
            with path.open('xb') as f:f.write(body)
        b.require(path.read_bytes()==body,'paired results')
    print(h)
