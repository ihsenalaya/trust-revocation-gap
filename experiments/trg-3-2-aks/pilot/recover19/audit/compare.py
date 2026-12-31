"""Recompute the contrasts from the published CSVs. Do not mix eligible and all slots."""
import argparse, csv, io, json, statistics, math
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import review19 as rev

def require(x,msg):
    if not x: raise ValueError(msg)

def trial(n):
    old=ROOT.parents[1]/'mixed16'
    d=(old/'app' if n<18 else old/'resume18/audit' if n==18 else ROOT)/('C'+str(n))
    if n>=19:
        rev.public(n,d)
    f=(d/'operations.csv').read_bytes()
    r=json.loads((d/'result.json').read_bytes())
    require(rev.digest(f)==r['sha256'] and r['trial']=='C'+str(n),'input')
    v=list(csv.DictReader(io.StringIO(f.decode('ascii'))))
    require(len({(q['src'],q['dst'],q['mode'],q['seq']) for q in v})==len(v)==3456,'scope')
    a=[q for q in v if q['in120']=='1']
    require(len(a)==1920,'recovery slots')
    return d,r,v,a

def cpu(r):
    z={x['role']:x['current_cpu_ns'] for x in r['probe_cpu']}
    return (z['client']+z['target'])/10**9

def match(old,new):
    def index(rows):
        result={}
        for src in ('client','target'):
            for mode in ('new','persistent'):
                a=sorted((q for q in rows if q['src']==src and q['mode']==mode),key=lambda q:int(q['seq']))
                require(len(a)==480,'flow denominator')
                for i,q in enumerate(a):
                    if q['executed']==q['accepted']=='1' and q['outcome']=='ok':
                        result[src,mode,i]=int(q['elapsed_ns'])
        return result
    x,y=index(old),index(new)
    return sorted((y[k]-x[k])/1e6 for k in x.keys()&y.keys())

def paired(n,ref):
    folder,r,rows,w=trial(n)
    _,b,_,base=trial(ref)
    t=json.loads((folder/'timing.json').read_bytes())
    require(t['trial']==r['trial'] and t['archive']==r['archive'],'signed timing source')
    diff=match(base,w)
    def count(a):
        return sum(x['executed']=='1' and x['outcome']=='ok' for x in a)
    def p95(a):
        return a[math.ceil(.95*len(a))-1] if a else None
    deferred=[q for q in rows if q['deferred']=='1']
    require(len(deferred)==r['delayed']['attempts'],'delayed')
    z=dict(reference=ref,trial=n,node='A' if n==19 else 'B',
           slots=len(w),reference_ok=count(base),ok=count(w),eligible=r['eligible120']['attempts'],
           eligible_executed=r['eligible120']['executed'],expired=sum(q['decision']=='expired' for q in w),
           late_replies=sum(q['outcome']!='ok' for q in w),
           deferred=len(deferred),old_rejected=sum(q['decision']=='stale_generation' for q in deferred),
           old_executed=sum(int(q['executed']) for q in deferred),unauthorized=r['inconsistent_or_unauthorized'],
           renewal_ok=t['confirmed'],renewal_n=t['renewal_generations'],expired_leases=t['expired_leases'],
           pending=t['pending'],unavailable=t['unavailable'],witness_ok=t['witness']['ok'],witness_n=t['witness']['n'],
           reference_cpu_s=cpu(b),cpu_s=cpu(r),delta_pct=round((cpu(r)/cpu(b)-1)*100,3),matched=len(diff),
           median_elapsed_delta_ms=statistics.median(diff) if diff else None,p95_elapsed_delta_ms=p95(diff),
           strict_continuity=t['continuity'],overall=t['overall'])
    for src in ('client','target'):
        a=r['persistent'][src]
        challenges=[q for q in rows if q['src']==src and q['lg']=='1']
        require(len(challenges)<=1,'duplicates')
        q=challenges[0] if challenges else {}
        for k in ('age_ns','gate_boot_margin_ns','gate_utc_margin_ns','old_executed','executed'):
            z[src+'_'+k]=q.get(k)
        for k in ('livegen','first_reserve_received_seq','first_return_success_seq'):
            z[src+'_'+k]=a[k]
    return z

def export(n):
    items=[paired(n,ref) for ref in ([16] if n==19 else [17,18])]
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(items[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(items)
    return buf.getvalue().encode('ascii')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('n',type=int,choices=(19,20))
    cli.add_argument('--write',action='store_true')
    arg=cli.parse_args()
    file=ROOT/('C%d'%arg.n)/'comparison.csv'
    data=export(arg.n)
    if arg.write and not file.exists():
        with file.open('xb') as f:f.write(data)
    require(file.read_bytes()==data,'comparison')
    print(rev.digest(data),file.name)
