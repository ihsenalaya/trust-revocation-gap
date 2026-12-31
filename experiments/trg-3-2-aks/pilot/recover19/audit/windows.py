"""Keep the original continuity verdict, including requests before local activation."""
import argparse, csv, io, json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import compare

def windows(n,run):
    folder,trial,rows,window=compare.trial(n)
    t=json.loads((folder/'timing.json').read_bytes())
    compare.require(trial['archive']==t['archive'] and t['trial']==f'C{n}', 'archive')
    out=folder/'windows.csv'
    if run:
        r=json.loads((run/'replayed-mixed.json').read_bytes())
        if not (r['verified_archive'] and r['attempt']==t['trial'] and
                r['archive_sha256']==t['archive'] and r['live120']['continuity']==t['continuity']):
            raise ValueError('replay')
        v=r['live120']
        buf=io.StringIO()
        w=csv.writer(buf,lineterminator='\n')
        w.writerow(('trial','scope','n','sent','received','ok','failed','late','closed'))
        for scope in ('from_restored_decision','from_restored_activation','from_final_activation','all','witness'):
            q=v['witness' if scope=='witness' else 'target']['all' if scope=='witness' else scope]
            w.writerow([t['trial'],scope]+[q[k] for k in ('n','sent','received','ok','failed','late','closed')])
        if not out.exists():
            with out.open('xb') as f:f.write(buf.getvalue().encode('ascii'))
        if out.read_bytes()!=buf.getvalue().encode('ascii'): raise ValueError('drift')
    items=list(csv.DictReader(io.StringIO(out.read_text())))
    compare.require([q['scope'] for q in items]==['from_restored_decision','from_restored_activation','from_final_activation','all','witness'],'windows')
    for q in items:
        compare.require(q['trial']==t['trial'] and int(q['n'])==int(q['ok'])+int(q['failed']) and
            0<=int(q['ok'])<=int(q['received'])<=int(q['sent'])<=int(q['n']),'count')
    for q,src in zip(items[2:],[t['final'],dict(n=len(rows),sent=sum(int(r['write']) for r in rows),
                received=sum(int(r['received']) for r in rows),ok=sum(r['outcome']=='ok' for r in rows)),t['witness']]):
        compare.require(all(int(q[k])==v for k,v in src.items()),'projection')
    print(compare.rev.digest(out.read_bytes()),out.name)

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('n',type=int,choices=(19,20))
    p.add_argument('--run',type=Path)
    opt=p.parse_args()
    windows(opt.n,opt.run)
