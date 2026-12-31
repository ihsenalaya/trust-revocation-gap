"""Supplementary PUT and scheduling bounds. Do not replace the primary API endpoint."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import statistics
HERE=Path(__file__).resolve().parent
# The private G reader imports a different module named compare.
import importlib.util
spec=importlib.util.spec_from_file_location('medium39_compare',HERE/'compare.py')
comp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(comp)
need=comp.need
import decompose

PIN={'h07':'12ac9c72881bde25c6481a60de798bcbd1e5c4da5aa9013b05a9a52e4253aaee',
     'h09':'039f51dae063245aac44b2f3e0ffdbe8b260d85b51401bcc9b0daad3c39ca7ad'}
M=10**6


def baseline(block, work):
    name=('diagnostic_'+block+'.csv')
    path=(comp.PARENT if block=='h07' else HERE)/name
    if work:
        data=decompose.project(work,block)
        need(hashlib.sha256(data).hexdigest()==PIN[block], 'baseline projection')
        if not path.exists() and block=='h09':
            with path.open('xb') as f:
                f.write(data)
        need(data==path.read_bytes().replace(b'\r\n',b'\n'), 'control changed')
    return list(csv.DictReader(io.StringIO(comp.pinned(path,PIN[block]).decode())))


def diagnostic(block,work):
    a=comp.checked(block,json.loads((HERE/'proof'/(block+'.json')).read_bytes(),
                                    object_pairs_hook=comp.unique),set())
    rows=baseline(block,work)
    for p in comp.report.LEVELS:
        t=a['multi']['timing']
        d=t['classes'][p]
        need(t['anchor']=='start' and d['matched']==d['n']==d['expected_anchor']==d['one_read']==d['due_reused'],
             'interval alignment')
        events=[a['events'][f'{p.lower()}-{i}'] for i in range(1,5)]
        need(all(e['get_v2'] and e['rv_equal'] and e['put_ns'] and e['api_ns'] for e in events),'status link')
        for v in ('HG','G'):
            c,=[r for r in rows if r['priority']==p and r['version']==v and r['block']==block]
            lo=[e['put_ns'][0]-int(c[f'put{i}_hi_ns']) for i,e in enumerate(events,1)]
            hi=[e['put_ns'][1]-int(c[f'put{i}_lo_ns']) for i,e in enumerate(events,1)]
            row=dict(block=block,priority=p,H_minus=v,n=4,put_lower_ms=statistics.mean(lo)/M,
                     put_upper_ms=statistics.mean(hi)/M,faster=sum(x<0 for x in hi),slower=sum(x>0 for x in lo),
                     intervals_H=d['n'],intervals_ref=int(c['gaps']))
            vals=[d['n']*t['periods_ns'][p]-int(c['period_ns'])*int(c['gaps']),
                  d['wait_ns']['sum']-int(c['sum_wait_ns']),d['residual_ns']['sum']-int(c['sum_residual_ns'])]
            total=d['gap_ns']['sum']-int(c['sum_gap_ns'])
            need(sum(vals)==total,'gap components')
            for label,x in zip(('period','wait','residual','gap'),vals+[total]):
                row[label+'_sum_diff_ms']=x/M if d['n']==int(c['gaps']) else None
            yield row


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--work',type=Path)
    cli.add_argument('--generate',action='store_true')
    args=cli.parse_args()
    rows=[row for block in PIN for row in diagnostic(block,args.work)]
    dest=HERE/'put.csv'
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=rows[0],lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
    data=out.getvalue().encode()
    if args.generate and not dest.exists():
        with dest.open('xb') as f:
            f.write(data)
    need(data==dest.read_bytes().replace(b'\r\n',b'\n'),'PUT output')
    print(len(rows),'comparisons checked')
