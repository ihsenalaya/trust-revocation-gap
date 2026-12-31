"""Recompute the contrasts from the published CSVs. Do not mix eligible and all slots."""
import argparse, csv, io, json, statistics, math
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import review21 as rev

def require(x,msg):
    if not x: raise ValueError(msg)

def trial(n):
    require(n in (19,20,21,22),'scope')
    old=ROOT.parents[1]/'recover19/audit'
    d=(old if n<21 else ROOT)/('C'+str(n))
    if n<21:
        import importlib.util
        code=old/'review19.py'
        require(not code.is_symlink() and rev.digest(code.read_bytes().replace(b'\r\n',b'\n'))==
                '4ea0a97c47a2b486e7fa71615e11549508b7621eecaa75223a6845b0041cb7ce','reader')
        spec=importlib.util.spec_from_file_location('reference19',code)
        reader=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        reader.public(n,d)
    else:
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
    old,b,old_rows,base=trial(ref)
    require(ref==n-2 and b['archive']==r['reference_archive'],'reference archive')
    rt=json.loads((old/'timing.json').read_bytes())
    require(rt['trial']==b['trial'] and rt['archive']==b['archive'],'reference timing')
    t=json.loads((folder/'timing.json').read_bytes())
    require(t['trial']==r['trial'] and t['archive']==r['archive'],'signed timing source')
    diff=match(base,w)
    def count(a):
        return sum(x['executed']=='1' and x['outcome']=='ok' for x in a)
    def p95(a):
        return a[math.ceil(.95*len(a))-1] if a else None
    deferred=[q for q in rows if q['deferred']=='1']
    require(len(deferred)==r['delayed']['attempts'],'delayed')
    z=dict(reference=ref,trial=n,worker_replaced=True,placement='A' if n==21 else 'B',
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
    with (folder/'reauthorization.csv').open(encoding='ascii',newline='') as f:
        recovery=list(csv.DictReader(f))
    require(len(recovery)==2,'pair size')
    for record,source,directory in zip(recovery,(rt,t),(old,folder)):
        frame=source['transitions']['restored']
        require(record['archive']==source['archive'] and record['trial']==source['trial'] and
                int(record['active_generation'])==frame['generation'],'restored frame')
        lower,upper=frame['T2_ns']
        ack0,ack1=[int(record['decision_to_active_ack_'+k+'_ns']) for k in ('lo','hi')]
        wait0,wait1=[int(record['active_ack_to_read_'+k+'_ns']) for k in ('lo','hi')]
        local0,local1=[int(record['read_end_to_map_'+k+'_ns']) for k in ('lo','hi')]
        dur=int(record['read_ns'])
        require(ack0<=ack1 and wait0<=wait1 and 0<=local0<=local1 and dur>=0 and
                ack0+wait0+dur<=frame['T1_ns'][0]<=frame['T1_ns'][1]<=ack1+wait1+dur and
                lower==int(record['decision_to_map_lo_ns'])==frame['T1_ns'][0]+local0 and
                upper==int(record['decision_to_map_hi_ns'])==frame['T1_ns'][1]+local1,'spans')
        with (directory/'windows.csv').open(encoding='ascii',newline='') as f:
            windows=list(csv.DictReader(f))
        for key in ('from_restored_decision','from_restored_activation'):
            win,=[w for w in windows if w['scope']==key]
            require(win['trial']==source['trial'] and all(record[key+'_'+k]==win[k]
                    for k in ('n','ok','failed')),'timing denominator')
    z['recovery_delta_lo_ns']=t['transitions']['restored']['T2_ns'][0]-rt['transitions']['restored']['T2_ns'][1]
    z['recovery_delta_hi_ns']=t['transitions']['restored']['T2_ns'][1]-rt['transitions']['restored']['T2_ns'][0]
    z['strict_failed_before']=int(recovery[0]['from_restored_decision_failed'])
    z['strict_n_before']=int(recovery[0]['from_restored_decision_n'])
    z['strict_failed_after']=int(recovery[1]['from_restored_decision_failed'])
    z['strict_n_after']=int(recovery[1]['from_restored_decision_n'])
    from reauthorization import application_window
    with (folder/'continuity.csv').open(encoding='ascii',newline='') as f:
        flows=list(csv.DictReader(f))
    require(len(flows)==8,'both groups of flows')
    for label,q,table,span in (('before',ref,old_rows,recovery[0]),('after',n,rows,recovery[1])):
        scope=[x for x in flows if x['trial']==f'C{q}']
        require(len(scope)==4 and {y['flow'] for y in scope}=={
           '_'.join((x['src'],x['dst'],x['mode'])) for x in table},'four distinct flows')
        for row in scope:
            part=[x for x in table if '_'.join((x['src'],x['dst'],x['mode']))==row['flow']]
            calc=application_window(part,int(row['first_seq']),int(row['last_seq']))
            require(all(row[k]==('' if v is None else str(v)) for k,v in calc.items()),'application window')
        require(sum(int(x['n']) for x in scope)==int(span['from_restored_decision_n']) and
                sum(int(x['transport_ok']) for x in scope)==int(span['from_restored_decision_ok']),'continuity')
        z['served_'+label]=sum(int(x['successful_execution']) for x in scope)
        z['stale_echoes_'+label]=sum(int(x['stale_echoes']) for x in scope)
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
    items=[paired(n,n-2)]
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(items[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(items)
    return buf.getvalue().encode('ascii')

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('n',type=int,choices=(21,22))
    cli.add_argument('--write',action='store_true')
    arg=cli.parse_args()
    file=ROOT/('C%d'%arg.n)/'comparison.csv'
    data=export(arg.n)
    if arg.write and not file.exists():
        with file.open('xb') as f:f.write(data)
    require(file.read_bytes()==data,'comparison')
    print(rev.digest(data),file.name)
