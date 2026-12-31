"""Read the verified reports. Recompute GET interval sums and paired PUT bounds."""
import argparse, csv, io, sys
from fractions import Fraction
from pathlib import Path
from statistics import mean

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import report
from report import need
M = 10**6

def project(work, block):
    modules = report.reader(work)
    arms, rows = report.checks(work, block, modules)
    slots = modules[0].reader().SLOTS
    out=[]
    for row in report.export(arms, rows):
        arm, p = row['version'], row['priority']
        a=arms[arm.lower()]
        t=a['multi']['timing']
        d=t['classes'][p]
        need(t['anchor']=='start' and d['matched']==d['n']==d['expected_anchor']==d['one_read']==d['due_reused'],
             'unmatched intervals')
        r=dict(block=block,priority=p,version=arm,gaps=d['n'],period_ns=t['periods_ns'][p],
               sum_wait_ns=d['wait_ns']['sum'],sum_residual_ns=d['residual_ns']['sum'],
               sum_gap_ns=d['gap_ns']['sum'],withdrawals=4)
        events=[a['events'][k] for k,v in slots.items() if v==p]
        need(len(events)==4,'withdrawals')
        for i,e in enumerate(events,1):
            need(e['get_v2'] and e['rv_equal'] and e['put_ns'] and e['api_ns'],'unlinked PUT')
            r[f'put{i}_lo_ns'],r[f'put{i}_hi_ns']=e['put_ns']
        out.append(r)
    payload=io.StringIO()
    writer=csv.DictWriter(payload,list(out[0]),lineterminator='\n')
    writer.writeheader()
    writer.writerows(out)
    return payload.getvalue().encode('ascii')

def replay(block, data):
    controls=(report.RESULTS/'hg07'/(block+'.csv')).read_bytes().replace(b'\r\n',b'\n')
    source=list(csv.DictReader(io.StringIO(controls.decode('ascii'))))
    rows=list(csv.DictReader(io.StringIO(data.decode('ascii'))))
    expected=[(p,v) for p in report.LEVELS for v in ('HG','E','F','G')]
    need(all([(r['priority'],r['version']) for r in seq]==expected for seq in (source,rows)), 'arms')
    values={}
    for r,s in zip(rows,source):
        p,v=r['priority'],r['version']
        need(r['gaps']==s['gaps'] and r['block']==s['block']==block and
             r['withdrawals']==s['withdrawals']==s['detected']=='4' and s['right_missing']=='0','population')
        a={k:int(x) for k,x in r.items() if k.endswith('_ns') or k=='gaps'}
        a['period_sum_ns']=a['gaps']*a['period_ns']
        need(a['period_sum_ns']+a['sum_wait_ns']+a['sum_residual_ns']==a['sum_gap_ns'] and
             a['sum_wait_ns']>=0 and 0<a['sum_gap_ns']<=int(s['max_gap_ns'])*a['gaps'], 'sum')
        need(all(0<=a[f'put{i}_lo_ns']<=a[f'put{i}_hi_ns'] for i in range(1,5)), 'PUT')
        values[p,v]=a
    for p in report.LEVELS:
        g=values[p,'G']
        for v in ('HG','E','F'):
            a=values[p,v]
            lo=[g[f'put{i}_lo_ns']-a[f'put{i}_hi_ns'] for i in range(1,5)]
            hi=[g[f'put{i}_hi_ns']-a[f'put{i}_lo_ns'] for i in range(1,5)]
            print(block,p,'G -',v,'PUT mean ms',round(mean(lo)/M,3),round(mean(hi)/M,3),
                  'slower/faster',sum(x>0 for x in lo),sum(x<0 for x in hi),'/4')
            if a['gaps']==g['gaps']:
                print('  equal counts',g['gaps'],'sum delta ns (period, wait, residual, intervals)',
                      *(g[k]-a[k] for k in ('period_sum_ns','sum_wait_ns','sum_residual_ns','sum_gap_ns')))

def constraints():
    def rate(periods):
        return sum(Fraction(240000, t) for t in periods)
    e=rate((4550,6840,8610))
    floor=Fraction(240000)/(e-rate((5000,8610)))
    print('minimum Medium ms',float(floor),'E nominal GET/min',float(e))
    for p,g in ((6050,6010),(6000,6000),(6000,5999),(6025,6010)):
        avg=rate((5000,p,8610))
        peaks=[sum(4*((w+gap-1)//gap) for gap in (4810,g,8600)) for w in (60000,72000)]
        print('period/gap ms',p,g,'60s/72s',*peaks,'GET/min',float(avg),
              'allowed',0<g<p<9000 and avg<=e and peaks==[120,144])

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--work',type=Path)
    cli.add_argument('--block',choices=report.BLOCKS,default='h07')
    cli.add_argument('--write',action='store_true')
    args=cli.parse_args()
    file=HERE/('diagnostic_'+args.block+'.csv')
    need(not file.is_symlink() and (args.work or not args.write),'scope')
    data=project(args.work.resolve(),args.block) if args.work else file.read_bytes().replace(b'\r\n',b'\n')
    replay(args.block,data)
    constraints()
    if args.write and not file.exists():
        with file.open('xb') as f:f.write(data)
    if file.exists():
        need(file.read_bytes().replace(b'\r\n',b'\n')==data,'projection drift')
    print(file.name, report.sha(data))
