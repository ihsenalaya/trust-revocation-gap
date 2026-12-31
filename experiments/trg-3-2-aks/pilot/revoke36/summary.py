"""Count raw departures and responses, with and without the time margin."""
import csv
from pathlib import Path
import statistics
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay36
from check_tcp import need

def read(name):
    with (HERE/name).open() as stream:
        return list(csv.DictReader(stream))

def totals():
    runs=read('integrated.csv')
    pairs=read('paired.csv')
    flows=read('flows.csv')
    scope=read('scope.csv')
    ids={r['run'] for r in runs}
    need(ids=={s['run'] for s in scope}=={x['run'] for x in flows} and len(scope)==len(ids)==2*len(pairs),'scope')
    for s in scope:
        q=replay36.replay.read(HERE/'proof'/(s['run']+'.json.gz'))
        need(q['raw_sha256']==s['archive_sha256'] and s['same_boot']=='True' and s['absence_confirmed_utc'],'receipt')
    result=[]
    for arm in ('serial','concurrent'):
        trial=[r for r in runs if r['variant']==arm]
        selected=[f for f in flows if f['run'] in {r['run'] for r in trial}]
        need(len(selected)==len(trial)*11,'flow count')
        out=dict(variant=arm,n=len(trial),closed_early=sum(x['closed_early']=='True' for x in trial))
        for k in ('read_start_ms','start_to_guard_ms','guard_hi_ms','guard_to_final_ms','T2_hi_ms',
                  'guard_fast_stable_start_ms','guard_fast_stable_confirm_ms',
                  'guard_stable_start_ms','T4_onset_ms','T4_confirmation_ms'):
            values=[float(x[k]) for x in trial if x[k]]
            out['median_'+k]=round(statistics.median(values),6) if len(values)==len(trial) else None
        for aux,label in [('False','primary'),('True','fast')]:
            source=[f for f in selected if f['auxiliary']==aux and f['target']=='True']
            prefix='fast_' if label=='fast' else ''
            for cut in ('T0','T0_strict','guard','guard_strict','T2','T2_strict'):
                for field in ('n','rx','ok'):
                    key=cut+'_'+field
                    out[label+'_'+key]=sum(int(f[key]) for f in source)
                    if cut in ('guard','guard_strict','T0','T0_strict'):
                        need(out[label+'_'+key]==sum(int(x[prefix+'post_'+key]) for x in trial),'trace aggregate '+key)
            for k in ('witness_n','witness_ok'):
                out[label+'_'+k]=sum(int(x[prefix+k]) for x in trial)
        result.append(out)
    return result

def timeline():
    # Descriptive complement to the prespecified decision-based comparison.
    runs=read('integrated.csv')
    plan=read('order.csv')
    ids={(x['run'],x['worker']) for x in runs}
    for path in ('scope.csv','detachment.csv'):
        table=read(path)
        need(len(table)==len(runs) and ids=={(x['run'],x['worker']) for x in table},'worker or run mismatch')
    completed=[x for x in plan if not (x['worker']=='B' and x['block']=='15')]
    need([(x['retry_of'] or x['run'],x['worker']) for x in runs]==
         [(x['run'],x['worker']) for x in completed],'complete blocks outside B15')
    times=[]
    for r in runs:
        signal=float(r['signal_to_decision_ms'])
        row={key:r[key] for key in ('run','worker','block','variant','retry_of','closed_early','signal_to_decision_ms')}
        for start,end in [('guard_hi_ms','signal_to_guard_ms'),('T2_hi_ms','signal_to_final_ms'),
                          ('T4_onset_ms','signal_to_stable_onset_ms'),('T4_confirmation_ms','signal_to_confirmation_ms')]:
            row[end]=round(signal+float(r[start]),6) if r[start] else None
        times.append(row)
    return times


def standalone():
    """Recheck the sole measured B15 arm without manufacturing a pair."""
    name='trg32-rx-b151a'
    r=replay36.replay.read(HERE/'standalone'/(name+'.json.gz'))
    scope=read('standalone_scope.csv')
    slot=replay36.slot(r,replay36.plan(read('order.csv')))
    need(len(scope)==1 and scope[0]['run']==name and scope[0]['worker']==slot['worker']
         and scope[0]['same_boot']=='True' and scope[0]['absence_confirmed_utc']
         and scope[0]['archive_sha256']==r['raw_sha256'],'B15 receipt')
    need(r['final_channel']=='REVOKED/applied' and r['reports_verified']==2 and
         r['policy']=='ingress+egress' and r['activation']['state']=='REVOKED'
         and r['guard']['grant']==r['guard']['pending']==0 and r['closed_early'] is True
         and r['signal_ns']<=r['T0_ns'],'B15 withdrawal')
    link=replay36.replay.attachments(r)
    need(link['worker']==slot['worker'],'B15 worker')
    row=replay36.measure.verify(r)
    row.update(worker=slot['worker'],block=slot['block'],variant=slot['variant'],
               closed_early=r['closed_early'],final_channel=r['final_channel'],
               signal_to_decision_ms=replay36.ms(r['T0_ns']-r['signal_ns']))
    row.update(replay36.timing(r,'parallel')[0])
    row.update(replay36.guard_fields(r))
    row.update(replay36.lookups(r,slot['variant'])[0])
    row.update(replay36.guard_effects(r)[0])
    row.update({k:v for k,v in link.items() if k not in ('worker','run')})
    return [row]


if __name__=='__main__':
    need(sys.argv[1:] in ([],['--generate']), 'usage: summary.py [--generate]')
    replay36.main(False)
    for name,rows in [('summary.csv',totals()),('timeline.csv',timeline()),('standalone.csv',standalone())]:
        raw=replay36.replay.table(rows).encode()
        file=HERE/name
        if sys.argv[1:]==['--generate']:
            file.write_bytes(raw)
        need(file.read_bytes()==raw,'mismatch '+name)
        print(name,len(rows))
