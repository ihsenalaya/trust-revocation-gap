"""Replay all published blocks without access to Kubernetes, credentials or private logs."""
import csv
import io
import json
from pathlib import Path
import sys
import gzip

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import measure
from check_tcp import need,unique

def attachments(r):
    links=r['links']
    a,b=links['attached']
    base,on,off=links['observer']
    c,d=links['close']
    need([x['k'] for x in (a,b,base,on,off,c,d)]==
         ['attach','attach','baseline','attached','detached','close','close'],'observer boundary')
    need(all(x['run']==r['run'] for x in (a,b,base,on,off,c,d)),'wrong worker stream')
    need([a['hook'],b['hook']]==['trg31_ingress','trg31_egress'] and 0<a['link']!=b['link']>0 and
         0<a['program']!=b['program']>0 and [a['link'],b['link']]==[c['link'],d['link']],'identity')
    need(len({x['parent'] for x in (a,b,base,on,off)})==len({x['child'] for x in (a,b,base,on,off)})==1
         and base['parent']!=base['child'],'cgroup identity')
    need(base['hi']<a['ns']<b['ns']<on['hi']<r['T0_ns']<r['counts'][-1]['ns']<c['ns']<d['ns']<off['lo'] and
         off['empty_after']==3 and off['sample']>on['sample']>base['sample']==0,'query time')
    need(all(len(x['hooks'])==2 and x['lo']<=x['hi']<=x['ns'] for x in (base,on,off)) and
         off['sample']>=on['sample']+3 and all(type(x['absent']) is bool for x in (c,d)),'query integrity')
    for i,x in enumerate((a,b)):
        for phase in (base,on,off):
            h=phase['hooks'][i]
            need(h['hook']==x['hook'] and h['program']==(x['program'] if phase is on else 0)
                 and h['link'] in (0,x['link'] if phase is on else 0),'query evidence')
    return dict(run=r['run'],worker=r['run'].split('-')[-1][0].upper(),before=0,during=2,
                after=0,empty_samples=off['empty_after'],same_live_cgroup=True,
                link_ids_exposed_by_observer=sum(bool(h['link']) for h in on['hooks']),
                direct_fd_absence_verified=sum(bool(x['absent']) for x in (c,d)),
                close_to_third_empty_ms=round((off['hi']-d['ns'])/1e6,6))

def order():
    with (HERE/'order.csv').open() as stream:
        entries=list(csv.DictReader(stream))
    need(len(entries)==len({x['run'] for x in entries})==40,'plan size')
    for w in 'AB':
        each=[x for x in entries if x['worker']==w]
        need(len(each)==20 and len([x for x in each if x['mode']=='watch' and x['order']=='1'])==5,'balance')
        need(sorted(int(x['phase_ms']) for x in each if x['order']=='1')==list(range(0,1000,100)),'phase balance')
        for b in range(1,11):
            a,c=[x for x in each if int(x['block'])==b]
            need([a['order'],c['order']]==['1','2'] and {a['mode'],c['mode']}=={'periodic','watch'} and
                 all(a[k]==c[k] for k in ('phase_ms','lead_ms')),'pair parameters')
    return entries

def read(f):
    r=json.loads(gzip.decompress(f.read_bytes()),object_pairs_hook=unique)
    need(r['run']+'.json.gz'==f.name,'file scope')
    return r

def derive(proofs):
    runs={r['run']:r for r in proofs}
    need(len(runs)==len(proofs)==len({r['raw_sha256'] for r in proofs}),'duplicate receipt')
    pilot,arms,links=[],[],[]
    plan={x['run']:x for x in order()}
    for run,r in sorted(runs.items()):
        links.append(attachments(r))
        row=measure.verify(r)
        row.update(worker=links[-1]['worker'],family=r['family'],phase_ms=r['phase_ms'],lead_ms=r['lead_ms'])
        if r['family']=='integrated':
            need(r['reports_verified']==2 and r['final_channel']=='REVOKED/applied' and r['policy']=='ingress+egress','integrated status')
            need(r['activation']['state']=='REVOKED' and r['mode']=='watch','integrated withdrawal')
            row.update(signal_to_decision_ms=round((r['T0_ns']-r['signal_ns'])/1e6,6),
                       final_channel=r['final_channel'],op_at_activation=r['activation']['op'],
                       reports_verified=r['reports_verified'])
            pilot.append(row)
        else:
            x=plan[r.get('retry_of') or run]
            need(r['family']=='paired' and r['mode']==x['mode'] and x['worker']==row['worker']
                 and all(int(x[k])==r[k] for k in ('phase_ms','lead_ms')),'unplanned conditions')
            row.update(block=int(x['block']),order=int(x['order']),image=r['image'],elf=r['elf'])
            arms.append(row)
    need(sorted(x['worker'] for x in pilot)==['A','B'],'two pilots')
    pairs=measure.paired(arms)
    tables={'integrated.csv':pilot,'detachment.csv':links}
    if pairs:
        tables.update({'runs.csv':arms,'paired.csv':pairs,'summary.csv':measure.summary(pairs)})
    return tables

def table(rows):
    f=io.StringIO()
    w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    return f.getvalue()

def replay(generate=False):
    data=[read(f) for f in sorted((HERE/'proof').glob('*.json.gz'))]
    tables=derive(data)
    for name,rows in tables.items():
        doc=HERE/name
        if generate:
            doc.write_bytes(table(rows).encode())
        need(doc.read_text()==table(rows),'divergence '+name)
        print(name,len(rows))
    return tables

if __name__=='__main__':
    replay(sys.argv[1:]==['--generate'])
