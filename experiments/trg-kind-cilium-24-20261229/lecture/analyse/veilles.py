"""Fin des huit flux sur la copie privée immuable ou à partir des segments publics."""
import json,csv,hashlib,sys
from pathlib import Path
KEYS='policies cnp ccnp pods deployments replicasets ata ceps'.split()
def need(x):
    if not x:raise ValueError('veille sans preuve concordante')
def dig(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def source(point,out):
    [path]=list((point/'pilots').glob('pilot-p2-plan-*'))
    d=json.loads((path/'p2.json').read_bytes())
    result={}
    for k in KEYS:
        file=path/('watch-'+k+'.jsonl')
        m=(d['cep_before'] if k=='ceps' else d['empty'if k in KEYS[:3] else 'before'][k])
        initial=m['metadata']['resourceVersion']
        seen={initial:1}
        def alias(rv):return seen.setdefault(rv,len(seen)+1)
        parts=[]
        for x in map(json.loads,file.read_text().splitlines()):
            changes=[alias(e['object']['metadata']['resourceVersion'])for e in x['events']]
            parts.append([x['start_ns']-d['stop_ns'],x['end_ns']-d['stop_ns'],x['rc'],alias(x['rv']),changes])
        result[k]=dict(digest=dig(file),parts=parts)
    with out.open('x')as f:json.dump(result,f,indent=2)
def replay(root,out):
    with out.open('x')as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(('phase','watch','segments','end_minus_stop_ns','through_stop','sha256'))
        margins={}
        for phase in ('instrument','acquisition'):
            a=root/'export'/phase
            [attempt]=list(map(json.loads,(a/'observations/attempts.jsonl').read_text().splitlines()))
            [j]=json.loads((a/'journal.json').read_bytes())['attempts']
            proof={p['path'].split('/')[-1]:p['sha256']for p in j['proofs']}
            seq=json.loads((root/'checks/veilles'/(phase+'.json')).read_bytes())
            need(set(seq)==set(KEYS))
            for k,rec in seq.items():
                need(rec['digest']==proof['watch-'+k+'.jsonl'])
                rv=1;end=None
                for l,h,rc,start,changes in rec['parts']:
                    need(l<=h and (end is None or end<=l) and start==rv and rc==0)
                    end=h
                    if changes:rv=changes[-1]
                need(end is not None)
                if k in attempt['watches']:
                    need(end==attempt['watches'][k]['through_ns']-attempt['stop_ns'])
                margins[phase,k]=end
                w.writerow((phase,k,len(rec['parts']),end,int(end>=0),rec['digest']))
    return margins
if __name__=='__main__':
    if sys.argv[1]=='--archive':source(Path(sys.argv[2]),Path(sys.argv[3]))
    else:replay(Path(__file__).resolve().parents[1],Path(sys.argv[1]))
